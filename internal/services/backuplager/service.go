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
	// Cloud är molnkopian (tillval). Nycklarna ligger i s3-access-key och
	// s3-secret-key.
	Cloud *Cloud `json:"cloud,omitempty"`
	// ProveWorkload är arbetslasten som återställningsprovet läser
	// tillbaka varje vecka, standard ldap (katalogen).
	ProveWorkload string `json:"proveWorkload,omitempty"`
}

// Status är svaret på GET /v1/status.
type Status struct {
	// Disk är etiketten på disken som sitter i; tom om ingen gör det.
	Disk string `json:"disk,omitempty"`
	// Since är när disken upptäcktes av tjänsten.
	Since time.Time `json:"since,omitzero"`
	// Prepared är när disken förbereddes.
	Prepared time.Time `json:"prepared,omitzero"`
	// Size är förrådets storlek och Free ledigt utrymme på disken, i byte.
	Size int64 `json:"size,omitempty"`
	Free int64 `json:"free,omitempty"`
	// Prune, RestoreTest och Cloud är de senaste körningarna.
	Prune       *Result `json:"prune,omitempty"`
	RestoreTest *Result `json:"restoreTest,omitempty"`
	Cloud       *Result `json:"cloud,omitempty"`
}

// Lager är backuplagret.
type Lager struct {
	dir     string
	clients []string
	log     *slog.Logger
	rest    http.Handler
	now     func() time.Time

	mu          sync.Mutex
	disk        string
	since       time.Time
	prune       *Result
	restoreTest *Result
	cloud       *Result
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
	var st Status
	if ok {
		st.Size, st.Free = Usage(l.dir)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st.Prune, st.RestoreTest, st.Cloud = l.prune, l.restoreTest, l.cloud
	if ok {
		st.Disk, st.Since, st.Prepared = m.Label, l.since, m.Prepared
	}
	return st
}

func (l *Lager) record(dst **Result, err error) {
	r := &Result{Time: l.now().UTC(), OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	}
	l.mu.Lock()
	*dst = r
	l.mu.Unlock()
}

// Maintain rensar, kontrollerar och provåterställer förrådet på disken som
// sitter i (ADR 0014). Bara backuplagret kan rensa.
func (l *Lager) Maintain(ctx context.Context, u *Underhall) {
	m, ok := l.marker()
	if !ok {
		err := errors.New("ingen backupdisk sitter i")
		l.log.Warn("rensning misslyckades", "fel", err)
		l.record(&l.prune, err)
		l.log.Warn("återställningsprov misslyckades", "fel", err)
		l.record(&l.restoreTest, err)
		return
	}
	err := u.Prune(ctx)
	if err == nil {
		err = u.Check(ctx)
	}
	if err != nil {
		l.log.Warn("rensning misslyckades", "disk", m.Label, "fel", err)
	} else {
		l.log.Info("rensning klar", "disk", m.Label, "ogonblicksbilder", u.snapshotCount(ctx, u.Repo, nil))
	}
	l.record(&l.prune, err)
	n, err := u.ProveRestore(ctx)
	if err != nil {
		l.log.Warn("återställningsprov misslyckades", "disk", m.Label, "arbetslast", u.ProveWorkload, "fel", err)
	} else {
		l.log.Info("återställningsprov klart", "disk", m.Label, "arbetslast", u.ProveWorkload, "filer", n)
	}
	l.record(&l.restoreTest, err)
}

// CopyToCloud kopierar backuperna på disken som sitter i till molnet.
func (l *Lager) CopyToCloud(ctx context.Context, u *Underhall) {
	m, ok := l.marker()
	err := errors.New("ingen backupdisk sitter i")
	if ok {
		err = u.CopyToCloud(ctx)
	}
	if err != nil {
		l.log.Warn("molnkopia misslyckades", "hink", u.Cloud.Bucket, "fel", err)
	} else {
		l.log.Info("molnkopia klar", "hink", u.Cloud.Bucket, "disk", m.Label)
	}
	l.record(&l.cloud, err)
}

// schedule kör f vid varje tidpunkt som next ger, tills ctx avbryts.
func schedule(ctx context.Context, next func(time.Time) time.Time, f func(context.Context)) {
	for {
		t := time.NewTimer(time.Until(next(time.Now())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			f(ctx)
		}
	}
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
		pw := filepath.Join(env.ConfigDir, "restic-password")
		if _, err := os.Stat(pw); err != nil {
			env.Log.Warn("förrådets lösenord saknas; ingen rensning, inget återställningsprov och ingen molnkopia")
		} else {
			u := &Underhall{Restic: "/restic", Repo: filepath.Join(DiskDir, RepoName), Password: pw, Tmp: "/tmp",
				ProveWorkload: cfg.ProveWorkload, Cloud: cfg.Cloud}
			if u.ProveWorkload == "" {
				u.ProveWorkload = "ldap"
			}
			// Rensning och prov söndag 03.00, efter nattens backup.
			go schedule(ctx, func(now time.Time) time.Time { return nextAt(now, 3, 0, time.Sunday, true) },
				func(ctx context.Context) { l.Maintain(ctx, u) })
			if cfg.Cloud != nil {
				ak, err1 := env.File("s3-access-key")
				sk, err2 := env.File("s3-secret-key")
				if err := errors.Join(err1, err2); err != nil {
					return fmt.Errorf("molnkopians nycklar saknas: %w", err)
				}
				u.CloudEnv = []string{"AWS_ACCESS_KEY_ID=" + strings.TrimSpace(string(ak)), "AWS_SECRET_ACCESS_KEY=" + strings.TrimSpace(string(sk))}
				// Molnkopian 05.00 varje natt, efter nattens backup.
				go schedule(ctx, func(now time.Time) time.Time { return nextAt(now, 5, 0, 0, false) },
					func(ctx context.Context) { l.CopyToCloud(ctx, u) })
			}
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
