// Package backuplager tar emot företagets backuper på den backupdisk som
// sitter i backupvärden (ADR 0014). Det är rest-server i läget append-only:
// värdarna kan lägga till backuper men aldrig ändra eller radera gamla.
package backuplager

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	restserver "github.com/restic/rest-server"

	"github.com/clbi/emergencycompany/internal/svc"
)

// DiskDir är där backupdisken syns i containern. Värden monterar disken med
// etiketten EC-BACKUP-<n> och delar monteringen in i containern.
const DiskDir = "/backupdisk"

// MarkerFile ligger i roten på en förberedd backupdisk.
const MarkerFile = "ec-backupdisk.json"

// Marker beskriver en förberedd backupdisk.
type Marker struct {
	// Label är diskens etikett, till exempel EC-BACKUP-1.
	Label string `json:"label"`
	// Prepared är när disken förbereddes.
	Prepared time.Time `json:"prepared"`
}

// Config är tjänstens config.json.
type Config struct {
	// Listen är adressen, standard ":443".
	Listen string `json:"listen,omitempty"`
	// Clients är namnen (CN) på klientcertifikaten som får skicka backuper:
	// värdarna och dirigenten.
	Clients []string `json:"clients"`
}

// Status är svaret på GET /v1/status.
type Status struct {
	// Disk är etiketten på disken som sitter i; tom om ingen gör det.
	Disk string `json:"disk,omitempty"`
	// Since är när disken upptäcktes av tjänsten.
	Since time.Time `json:"since,omitzero"`
	// Prepared är när disken förbereddes.
	Prepared time.Time `json:"prepared,omitzero"`
}

// Lager är backuplagret.
type Lager struct {
	dir     string
	clients []string
	log     *slog.Logger
	rest    http.Handler
	now     func() time.Time

	mu    sync.Mutex
	disk  string
	since time.Time
}

// New skapar backuplagret för en backupdisk monterad på dir.
func New(dir string, clients []string, log *slog.Logger) (*Lager, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	rest, err := restserver.NewHandler(&restserver.Server{
		Path:       dir,
		NoAuth:     true, // klientcertifikaten kontrolleras före
		AppendOnly: true,
	})
	if err != nil {
		return nil, err
	}
	return &Lager{dir: dir, clients: clients, log: log, rest: rest, now: time.Now}, nil
}

// marker läser vilken backupdisk som sitter i, och loggar när den byts.
func (l *Lager) marker() (Marker, bool) {
	var m Marker
	b, err := os.ReadFile(filepath.Join(l.dir, MarkerFile))
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil || m.Label == "" {
		if l.disk != "" {
			l.log.Warn("backupdisk urtagen", "disk", l.disk)
			l.disk, l.since = "", time.Time{}
		}
		return Marker{}, false
	}
	if m.Label != l.disk {
		l.log.Info("backupdisk isatt", "disk", m.Label, "forberedd", m.Prepared.Format(time.DateOnly))
		l.disk, l.since = m.Label, l.now()
	}
	return m, true
}

// Status ger disken som sitter i.
func (l *Lager) Status() Status {
	m, ok := l.marker()
	if !ok {
		return Status{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return Status{Disk: m.Label, Since: l.since, Prepared: m.Prepared}
}

func clientName(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// statusWriter minns svarskoden.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

func (l *Lager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cn := clientName(r)
	if !slices.Contains(l.clients, cn) {
		l.log.Warn("nekad klient", "klient", cn, "fran", r.RemoteAddr)
		http.Error(w, "klientcertifikatet får inte skicka backuper hit", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/v1/status" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(l.Status())
		return
	}
	m, ok := l.marker()
	if !ok {
		l.log.Warn("ingen backupdisk", "klient", cn)
		http.Error(w, "ingen backupdisk sitter i backupvärden", http.StatusServiceUnavailable)
		return
	}
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	l.rest.ServeHTTP(sw, r)
	if sw.code == http.StatusForbidden && (r.Method == http.MethodDelete || r.Method == http.MethodPost) {
		// Bara tillägg är tillåtna. Den som försöker radera eller skriva över
		// en backup ska synas i socd (ADR 0014).
		l.log.Warn("nekad radering av backup", "klient", cn, "disk", m.Label, "metod", r.Method, "sokvag", r.URL.Path)
	}
}

// Service är backuplagret. Det läser config.json, tls.crt och tls.key
// (servercertifikat) och ca.crt (företagets CA, för klientcertifikaten).
var Service = svc.Service{
	Name:        "backuplager",
	Description: "tar emot backuper till backupdisken, bara tillägg",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":443"
		}
		if len(cfg.Clients) == 0 {
			return errors.New("inga klienter angivna")
		}
		caPEM, err := env.File("ca.crt")
		if err != nil {
			return fmt.Errorf("företagets CA saknas: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("ca.crt innehåller inget certifikat")
		}
		cert, err := tls.LoadX509KeyPair(filepath.Join(env.ConfigDir, "tls.crt"), filepath.Join(env.ConfigDir, "tls.key"))
		if err != nil {
			return err
		}
		l, err := New(DiskDir, cfg.Clients, env.Log)
		if err != nil {
			return err
		}
		if st := l.Status(); st.Disk == "" {
			env.Log.Warn("ingen backupdisk sitter i; backuper misslyckas tills en förberedd disk sätts i")
		}
		srv := &http.Server{
			Addr:              cfg.Listen,
			Handler:           l,
			ReadHeaderTimeout: 30 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
				ClientCAs:    pool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
			},
		}
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx)
		}()
		env.Log.Info("backuplagret lyssnar", "adress", cfg.Listen, "klienter", strings.Join(cfg.Clients, ","))
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	},
}
