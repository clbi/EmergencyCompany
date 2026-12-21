// Command ec-klient är klientagenten på företagets datorer. På Windows
// installeras den av setup.ps1 och körs som Windows-tjänst (ADR 0008); på Mac
// och Linux installeras den av install.sh och körs med launchd eller systemd
// (ADR 0015). Med -simulerad kör den mot en låtsad dator, för demo och tester.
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
	goruntime "runtime"
	"syscall"

	"github.com/clbi/emergencycompany/internal/klientagent"
	"github.com/clbi/emergencycompany/internal/version"
)

func usage() {
	fmt.Fprintln(os.Stderr, `användning:
  ec-klient install -server https://klient.exempel.se -token <token> [-ca foretags-ca.crt]
  ec-klient run        kör agenten (som tjänst eller i förgrunden)
  ec-klient checkin    checkar in en gång
  ec-klient anvandare  lägger till utdelningar och CA för den inloggade (Mac och Linux)
  ec-klient version

  -simulerad windows|darwin|linux kör mot en låtsad dator i -dir`)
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
	caFile := fs.String("ca", "", "företagets CA (install)")
	sim = fs.String("simulerad", "", "låtsad plattform: windows, darwin eller linux")
	_ = fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "install":
		if *server == "" || *token == "" {
			usage()
		}
		err = klientagent.SaveConfig(*dir, klientagent.Config{Server: *server, Token: *token})
		if err == nil && *caFile != "" {
			var b []byte
			if b, err = os.ReadFile(*caFile); err == nil {
				err = os.WriteFile(filepath.Join(*dir, klientagent.CAFile), b, 0o600)
			}
		}
		if err == nil && *sim == "" {
			err = installService()
		}
		if err == nil {
			fmt.Println("ec-klient är installerad och checkar in hos", *server)
		}
	case "run":
		err = runService(func(ctx context.Context) error {
			a := newAgent(*dir)
			// Tjänsten byter ut sig själv när klienthanteringen har en ny
			// version, och startas sedan om av tjänstehanteraren (ADR 0021).
			if exe, err := os.Executable(); err == nil && *sim == "" {
				a.Exe = exe
			}
			return a.Run(ctx)
		})
	case "checkin":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_, err = newAgent(*dir).Checkin(ctx)
	case "anvandare":
		home, _ := os.UserHomeDir()
		err = (&klientagent.User{OS: goruntime.GOOS, Home: home}).Apply(context.Background())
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

var sim *string

func newAgent(dir string) *klientagent.Agent {
	var out io.Writer = os.Stderr
	if f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		out = io.MultiWriter(os.Stderr, f)
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	sys := klientagent.NewSystem(dir)
	tunnel := klientagent.NewTunnel(sys)
	if *sim != "" {
		s := &klientagent.Simulated{Dir: dir, Platform: *sim}
		sys, tunnel = s, klientagent.SimulatedTunnel{Sim: s}
	}
	return &klientagent.Agent{Dir: dir, Sys: sys, Tunnel: tunnel, Log: log, Version: version.Version}
}
