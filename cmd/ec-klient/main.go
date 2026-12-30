// Command ec-klient is the client agent on the company's computers. On Windows
// it is installed by setup.ps1 and runs as a Windows service (ADR 0008); on Mac
// and Linux it is installed by install.sh and runs with launchd or systemd
// (ADR 0015). With -simulated it runs against a pretend computer, for demos and tests.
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

	"github.com/clbi/emergencycompany/internal/clientagent"
	"github.com/clbi/emergencycompany/internal/version"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  ec-klient install -server https://clients.exempel.se -token <token> [-ca foretags-ca.crt]
  ec-klient run        runs the agent (as a service or in the foreground)
  ec-klient checkin    checks in once
  ec-klient user       adds shares and the CA for the signed-in user (Mac and Linux)
  ec-klient version

  -simulated windows|darwin|linux runs against a pretend computer in -dir`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", clientagent.DefaultDir(), "the agent's directory")
	server := fs.String("server", "", "client management's address (install)")
	token := fs.String("token", "", "installation token (install)")
	caFile := fs.String("ca", "", "the company CA (install)")
	sim = fs.String("simulated", "", "pretend platform: windows, darwin or linux")
	fs.Var(fs.Lookup("simulated").Value, "simulerad", "same as -simulated")
	_ = fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "install":
		if *server == "" || *token == "" {
			usage()
		}
		err = clientagent.SaveConfig(*dir, clientagent.Config{Server: *server, Token: *token})
		if err == nil && *caFile != "" {
			var b []byte
			if b, err = os.ReadFile(*caFile); err == nil {
				err = os.WriteFile(filepath.Join(*dir, clientagent.CAFile), b, 0o600)
			}
		}
		if err == nil && *sim == "" {
			err = installService()
		}
		if err == nil {
			fmt.Println("ec-klient is installed and checks in with", *server)
		}
	case "run":
		err = runService(func(ctx context.Context) error {
			a := newAgent(*dir)
			// The service replaces itself when client management has a new
			// version, and is then restarted by the service manager (ADR 0021).
			if exe, err := os.Executable(); err == nil && *sim == "" {
				a.Exe = exe
			}
			return a.Run(ctx)
		})
	case "checkin":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_, err = newAgent(*dir).Checkin(ctx)
	case "user", "anvandare": // anvandare: the name in older versions
		home, _ := os.UserHomeDir()
		err = (&clientagent.User{OS: goruntime.GOOS, Home: home}).Apply(context.Background())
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

func newAgent(dir string) *clientagent.Agent {
	var out io.Writer = os.Stderr
	if f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		out = io.MultiWriter(os.Stderr, f)
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	sys := clientagent.NewSystem(dir)
	tunnel := clientagent.NewTunnel(sys)
	if *sim != "" {
		s := &clientagent.Simulated{Dir: dir, Platform: *sim}
		sys, tunnel = s, clientagent.SimulatedTunnel{Sim: s}
	}
	return &clientagent.Agent{Dir: dir, Sys: sys, Tunnel: tunnel, Log: log, Version: version.Version}
}
