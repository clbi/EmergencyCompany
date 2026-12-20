// Package svc är ramverket för EmergencyCompanys egna tjänster. Alla tjänster
// byggs in i en binär, ec-svc, och startas med tjänstens namn som första
// argument. Värdagenten kör dem i en container med konfigurationen i /etc/ec
// och beständig data i /data (se ADR 0005).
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
	"time"

	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/version"
)

// Sökvägar i tjänstens container.
const (
	ConfigDir = "/etc/ec"
	DataDir   = "/data"
)

// Service är en tjänst.
type Service struct {
	Name        string
	Description string
	Run         func(ctx context.Context, env *Env) error
}

// Env är det en tjänst får när den startar.
type Env struct {
	Log       *slog.Logger
	ConfigDir string
	DataDir   string
	Args      []string
}

// Config läser /etc/ec/config.json till v och avvisar okända fält.
func (e *Env) Config(v any) error {
	b, err := os.ReadFile(filepath.Join(e.ConfigDir, "config.json"))
	if err != nil {
		return fmt.Errorf("läs konfiguration: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("ogiltig konfiguration: %w", err)
	}
	return nil
}

// File läser en annan fil i /etc/ec, till exempel ett certifikat.
func (e *Env) File(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(e.ConfigDir, name))
}

// Main kör tjänsten som anges i os.Args[1] och avslutar processen.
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
	s, ok := byName[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "okänd tjänst %q\n", args[0])
		usage(stderr, services)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	env := &Env{ConfigDir: dirFromEnv("EC_CONFIG_DIR", ConfigDir), DataDir: dirFromEnv("EC_DATA_DIR", DataDir), Args: args[1:]}
	var exp *logging.Exporter
	logDir := filepath.Join(env.DataDir, "logg")
	if st, err := os.Stat(env.DataDir); err != nil || !st.IsDir() {
		logDir = filepath.Join(os.TempDir(), "ec-logg")
	}
	if e, err := logging.NewExporter(logDir, os.Getenv("EC_SOCD"), s.Name); err == nil {
		exp = e
		go exp.Run(ctx, 10*time.Second)
	}
	env.Log = logging.New(logging.Options{Component: s.Name, Output: stderr, Exporter: exp})
	env.Log.Info("tjänsten startar", "version", version.Version)

	err := s.Run(ctx, env)
	if exp != nil {
		fctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = exp.Flush(fctx)
		cancel()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		env.Log.Error("tjänsten avslutades med fel", "fel", err)
		return 1
	}
	env.Log.Info("tjänsten stoppad")
	return 0
}

func usage(w io.Writer, services []Service) {
	_, _ = fmt.Fprintln(w, "användning: ec-svc <tjänst> [argument]")
	sorted := append([]Service(nil), services...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, s := range sorted {
		_, _ = fmt.Fprintf(w, "  %-10s %s\n", s.Name, s.Description)
	}
	_, _ = fmt.Fprintln(w, "  version    skriv ut version")
}

func dirFromEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Exists säger om en fil finns.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}
