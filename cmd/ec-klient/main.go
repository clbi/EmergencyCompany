// Command ec-klient är klientagenten på företagets Windows-datorer. Den
// installeras av setup.ps1 när Windows installeras och körs sedan som
// Windows-tjänst (se ADR 0008). Utanför Windows kör den mot en simulerad
// dator, för demo och tester.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/clbi/emergencycompany/internal/klientagent"
	"github.com/clbi/emergencycompany/internal/version"
)

func usage() {
	fmt.Fprintln(os.Stderr, `användning:
  ec-klient install -server https://klient.exempel.se -token <token>
  ec-klient run        kör agenten (som tjänst eller i förgrunden)
  ec-klient checkin    checkar in en gång
  ec-klient version`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", klientagent.DefaultDir(), "agentens katalog")
	server := fs.String("server", "", "klienthanteringens adress (install)")
	token := fs.String("token", "", "installationstoken (install)")
	_ = fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "install":
		if *server == "" || *token == "" {
			usage()
		}
		if err = klientagent.SaveConfig(*dir, klientagent.Config{Server: *server, Token: *token}); err == nil {
			err = installService()
		}
		if err == nil {
			fmt.Println("ec-klient är installerad och checkar in hos", *server)
		}
	case "run":
		err = runService(func(ctx context.Context) error { return newAgent(*dir).Run(ctx) })
	case "checkin":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_, err = newAgent(*dir).Checkin(ctx)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ec-klient:", err)
		os.Exit(1)
	}
}

func newAgent(dir string) *klientagent.Agent {
	var out io.Writer = os.Stderr
	if f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		out = io.MultiWriter(os.Stderr, f)
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	return &klientagent.Agent{Dir: dir, Sys: klientagent.NewSystem(dir), Log: log, Version: version.Version}
}
