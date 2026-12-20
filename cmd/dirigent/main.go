// Command dirigent kör webb-GUI:t och planmotorn som bygger upp företagets miljö.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/gui"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	var (
		showVersion = flag.Bool("version", false, "skriv ut version och avsluta")
		listen      = flag.String("listen", ":8080", "adress för webb-GUI:t")
		stateDir    = flag.String("state-dir", "/var/lib/emergencycompany/dirigent", "katalog för tillstånd och loggbuffert")
		socd        = flag.String("socd", "", "adress till socd för loggexport, till exempel https://socd.intern:4318")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	if err := run(*listen, *stateDir, *socd); err != nil {
		fmt.Fprintln(os.Stderr, "dirigent:", err)
		os.Exit(1)
	}
}

func run(listen, stateDir, socd string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	exp, err := logging.NewExporter(filepath.Join(stateDir, "logg"), socd, "dirigent")
	if err != nil {
		return err
	}
	go exp.Run(ctx, 10*time.Second)
	log := logging.New(logging.Options{Component: "dirigent", Output: os.Stderr, Exporter: exp})
	log.Info("dirigent startar", "version", version.Version, "listen", listen)

	reg, err := hosts.Open(stateDir)
	if err != nil {
		return err
	}
	disc := &pairing.Discovery{}
	go func() {
		if err := disc.Listen(ctx, fmt.Sprintf(":%d", pairing.AnnouncePort)); err != nil {
			log.Warn("kan inte lyssna efter värdar", "fel", err)
		}
	}()
	env := &Env{Hosts: reg, Discovery: disc}

	eng, err := plan.New(Steps(env), plan.FileStore{Path: filepath.Join(stateDir, "plan.json")}, log)
	if err != nil {
		return err
	}
	eng.WaitForRetry = true

	srv := &http.Server{Addr: listen, Handler: gui.Handler(eng), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() {
		if err := eng.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("planen stannade", "fel", err)
		} else if err == nil {
			log.Info("planen är klar")
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exp.Flush(shutdown)
	log.Info("dirigent stängs")
	return srv.Shutdown(shutdown)
}
