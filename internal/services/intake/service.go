// Package intake receives packages from collectors (ec-export -collect) on
// the router's internet side (ADR 0029). It only goes one way: a collector
// can hand in a new package, but never read, list, change or delete
// anything. Only the conductor can, on an address in the company network.
//
// The packages are sealed with the company's passphrase before they are
// sent, so the service cannot read them either.
package intake

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
)

const (
	// keepDays is how many days with packages are kept.
	keepDays = 30
	// maxPerDay limits how much someone with a stolen token can send. Older
	// days are only removed when a new day begins, so the good packages
	// cannot be pushed out in one night.
	maxPerDay = 5
)

// maxSealed is the largest package: MaxSize before it is encrypted.
const maxSealed = export.MaxSize + 1<<10

// Config is the service's config.json.
type Config struct {
	// Listen is where collectors hand in packages, reachable from the internet.
	Listen string `json:"listen"`
	// Admin is where the conductor fetches them, in the company network.
	Admin string `json:"admin"`
	// TokenSHA256 is the hash of the collectors' token, in hex.
	TokenSHA256 string `json:"tokenSha256"`
}

// Package is a received package.
type Package struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Received time.Time `json:"received"`
}

var (
	sentName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ecx$`)
	storedName = regexp.MustCompile(`^\d{8}T\d{9}-[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ecx$`)
)

const stamp = "20060102T150405.000"

type store struct {
	dir string
	log *slog.Logger
	now func() time.Time
	mu  sync.Mutex
}

// list gives the packages, newest first.
func (s *store) list() ([]Package, error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := []Package{}
	for _, f := range files {
		if !storedName.MatchString(f.Name()) {
			continue
		}
		i, err := f.Info()
		if err != nil {
			return nil, err
		}
		t, err := time.Parse("20060102T150405", f.Name()[:15])
		if err != nil {
			continue
		}
		out = append(out, Package{Name: f.Name(), Size: i.Size(), Received: t})
	}
	slices.SortFunc(out, func(a, b Package) int { return strings.Compare(b.Name, a.Name) })
	return out, nil
}

var errTooMany = fmt.Errorf("only %d packages a day are accepted", maxPerDay)

func (s *store) checkDay() error {
	list, err := s.list()
	if err != nil {
		return err
	}
	n := 0
	for _, p := range list {
		if strings.HasPrefix(p.Name, s.now().UTC().Format("20060102")) {
			n++
		}
	}
	if n >= maxPerDay {
		return errTooMany
	}
	return nil
}

func (s *store) put(name string, r io.Reader) error {
	s.mu.Lock() // one at a time; there is one collector
	defer s.mu.Unlock()
	if err := s.checkDay(); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".new-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()
	head := make([]byte, 64)
	if _, err := io.ReadFull(r, head); err != nil || !export.IsEncrypted(head) {
		return errNotSealed
	}
	if _, err := f.Write(head); err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	stored := strings.Replace(s.now().UTC().Format(stamp), ".", "", 1) + "-" + name
	if err := os.Rename(f.Name(), filepath.Join(s.dir, stored)); err != nil {
		return err
	}
	s.log.Info("package received", "name", stored)
	return s.prune()
}

var errNotSealed = errors.New("the package is not encrypted")

// prune keeps the packages from the latest keepDays days that have any.
func (s *store) prune() error {
	list, err := s.list()
	if err != nil {
		return err
	}
	days := map[string]bool{}
	for _, p := range list {
		if days[p.Name[:8]] = true; len(days) > keepDays {
			if err := os.Remove(filepath.Join(s.dir, p.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// collectorHandler is what the internet reaches.
func (s *store) collectorHandler(tokenHash string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/packages/{name}", func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(tokenHash)) != 1 {
			s.log.Warn("package denied: wrong token", "from", r.RemoteAddr)
			http.Error(w, "wrong token", http.StatusForbidden)
			return
		}
		name := r.PathValue("name")
		if !sentName.MatchString(name) {
			http.Error(w, "invalid name", http.StatusBadRequest)
			return
		}
		err := s.put(name, http.MaxBytesReader(w, r.Body, maxSealed))
		var tooLarge *http.MaxBytesError
		switch {
		case err == nil:
			w.WriteHeader(http.StatusCreated)
		case errors.Is(err, errTooMany):
			s.log.Warn("package denied: too many today", "from", r.RemoteAddr)
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case errors.Is(err, errNotSealed):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.As(err, &tooLarge):
			http.Error(w, "the package is too large", http.StatusRequestEntityTooLarge)
		default:
			s.log.Error("a package could not be received", "error", err)
			http.Error(w, "the package could not be saved", http.StatusInternalServerError)
		}
	})
	return mux
}

// adminHandler is what the conductor reaches.
func (s *store) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/packages", func(w http.ResponseWriter, _ *http.Request) {
		list, err := s.list()
		if err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		httpjson.Write(w, http.StatusOK, list)
	})
	mux.HandleFunc("GET /v1/packages/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !storedName.MatchString(r.PathValue("name")) {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(filepath.Join(s.dir, r.PathValue("name")))
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.Copy(w, f)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != pki.ConductorName {
			httpjson.Error(w, http.StatusForbidden, errors.New("only the conductor may read packages"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Service is the receiver. It reads config.json, tls.crt and tls.key (its own
// certificate, which the collectors recognise it by) and admin-ca.crt (the
// conductor's CA).
var Service = svc.Service{
	Name:        "intake",
	Description: "receives packages from ec-export's scheduled collection, one way",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if len(cfg.TokenSHA256) != 64 {
		return errors.New("tokenSha256 is missing")
	}
	ca, err := env.File("admin-ca.crt")
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return errors.New("admin-ca.crt contains no certificate")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
	if err != nil {
		return err
	}
	st := &store{dir: filepath.Join(env.DataDir, "packages"), log: env.Log, now: time.Now}
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return err
	}
	servers := []*http.Server{
		{Addr: cfg.Listen, Handler: st.collectorHandler(cfg.TokenSHA256), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Minute, MaxHeaderBytes: 8 << 10,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}},
		{Addr: cfg.Admin, Handler: st.adminHandler(), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}},
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errc <- s.ListenAndServeTLS("", "") }()
	}
	env.Log.Info("listening", "address", cfg.Listen, "admin", cfg.Admin)
	select {
	case <-ctx.Done():
		for _, s := range servers {
			_ = s.Close()
		}
		return nil
	case err := <-errc:
		return err
	}
}
