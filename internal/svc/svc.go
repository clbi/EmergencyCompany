// Package svc is the framework for EmergencyCompany's own services. All services
// are built into one binary, ec-svc, and started with the service's name as the first
// argument. The host agent runs them in a container with the configuration in /etc/ec
// and persistent data in /data (see ADR 0005).
package svc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/oldnames"
	"github.com/clbi/emergencycompany/internal/version"
)

// Paths in the service's container.
const (
	ConfigDir = "/etc/ec"
	DataDir   = "/data"
)

// Service is a service.
type Service struct {
	Name        string
	Description string
	Run         func(ctx context.Context, env *Env) error
}

// Env is what a service gets when it starts.
type Env struct {
	Log       *slog.Logger
	ConfigDir string
	DataDir   string
	Args      []string
}

// Config reads /etc/ec/config.json into v and rejects unknown fields.
func (e *Env) Config(v any) error {
	b, err := os.ReadFile(filepath.Join(e.ConfigDir, "config.json"))
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	return nil
}

// File reads another file in /etc/ec, for example a certificate.
func (e *Env) File(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(e.ConfigDir, name))
}

// Main runs the service given in os.Args[1] and exits the process.
func Main(services []Service) {
	os.Exit(run(os.Args[1:], services, os.Stderr))
}

func run(args []string, services []Service, stderr io.Writer) int {
	byName := map[string]Service{}
	for _, s := range services {
		byName[s.Name] = s
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		usage(stderr, services)
		return 2
	}
	if args[0] == "version" {
		_, _ = fmt.Fprintln(stderr, version.Version)
		return 0
	}
	// A container from before the services got English names (ADR 0053) starts
	// with the old name until the conductor has deployed it again.
	s, ok := byName[oldnames.Workload(args[0])]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "unknown service %q\n", args[0])
		usage(stderr, services)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	env := &Env{ConfigDir: dirFromEnv("EC_CONFIG_DIR", ConfigDir), DataDir: dirFromEnv("EC_DATA_DIR", DataDir), Args: args[1:]}
	// The services log JSON to stderr. The host agent reads the container's
	// log and forwards it to socd (ADR 0004).
	env.Log = logging.New(logging.Options{Component: s.Name, Output: stderr})
	env.Log.Info("the service is starting", "version", version.Version)

	err := s.Run(ctx, env)
	if err != nil && !errors.Is(err, context.Canceled) {
		env.Log.Error("the service ended with an error", "error", err)
		return 1
	}
	env.Log.Info("the service stopped")
	return 0
}

func usage(w io.Writer, services []Service) {
	_, _ = fmt.Fprintln(w, "usage: ec-svc <service> [arguments]")
	sorted := append([]Service(nil), services...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, s := range sorted {
		_, _ = fmt.Fprintf(w, "  %-10s %s\n", s.Name, s.Description)
	}
	_, _ = fmt.Fprintln(w, "  version    print the version")
}

func dirFromEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Exists says whether a file exists.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}
