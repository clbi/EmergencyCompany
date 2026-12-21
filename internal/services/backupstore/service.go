// Package backuplager receives the company's backups on the backup disk that
// is in the backup host (ADR 0014). It is rest-server in append-only mode:
// the hosts can add backups but never change or delete old ones.
package backupstore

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

// DiskDir is where the backup disk is visible in the container. The host mounts the disk with
// the label EC-BACKUP-<n> and shares the mount into the container.
const DiskDir = "/backupdisk"

// MarkerFile is in the root of a prepared backup disk.
const MarkerFile = "ec-backupdisk.json"

// Marker describes a prepared backup disk.
type Marker struct {
	// Label is the disk's label, for example EC-BACKUP-1.
	Label string `json:"label"`
	// Prepared is when the disk was prepared.
	Prepared time.Time `json:"prepared"`
}

// Config is the service's config.json.
type Config struct {
	// Listen is the address, default ":443".
	Listen string `json:"listen,omitempty"`
	// Clients are the names (CN) of the client certificates that may send backups:
	// the hosts and the conductor.
	Clients []string `json:"clients"`
	// Cloud is the cloud copy (optional). The keys are in s3-access-key and
	// s3-secret-key.
	Cloud *Cloud `json:"cloud,omitempty"`
	// ProveWorkload is the workload that the restore test reads
	// back every week, default ldap (the directory).
	ProveWorkload string `json:"proveWorkload,omitempty"`
}

// Status is the answer to GET /v1/status.
type Status struct {
	// Disk is the label of the disk that is inserted; empty if none is.
	Disk string `json:"disk,omitempty"`
	// Since is when the disk was detected by the service.
	Since time.Time `json:"since,omitzero"`
	// Prepared is when the disk was prepared.
	Prepared time.Time `json:"prepared,omitzero"`
	// Size is the repository's size and Free the free space on the disk, in bytes.
	Size int64 `json:"size,omitempty"`
	Free int64 `json:"free,omitempty"`
	// Prune, RestoreTest and Cloud are the latest runs.
	Prune       *Result `json:"prune,omitempty"`
	RestoreTest *Result `json:"restoreTest,omitempty"`
	Cloud       *Result `json:"cloud,omitempty"`
}

// Store is the backup store.
type Store struct {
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

// New creates the backup store for a backup disk mounted on dir.
func New(dir string, clients []string, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	rest, err := restserver.NewHandler(&restserver.Server{
		Path:       dir,
		NoAuth:     true, // the client certificates are checked before
		AppendOnly: true,
	})
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, clients: clients, log: log, rest: rest, now: time.Now}, nil
}

// marker reads which backup disk is inserted, and logs when it changes.
func (l *Store) marker() (Marker, bool) {
	var m Marker
	b, err := os.ReadFile(filepath.Join(l.dir, MarkerFile))
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil || m.Label == "" {
		if l.disk != "" {
			l.log.Warn("backup disk removed", "disk", l.disk)
			l.disk, l.since = "", time.Time{}
		}
		return Marker{}, false
	}
	if m.Label != l.disk {
		l.log.Info("backup disk inserted", "disk", m.Label, "prepared", m.Prepared.Format(time.DateOnly))
		l.disk, l.since = m.Label, l.now()
	}
	return m, true
}

// Status gives the disk that is inserted.
func (l *Store) Status() Status {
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

func (l *Store) record(dst **Result, err error) {
	r := &Result{Time: l.now().UTC(), OK: err == nil}
	if err != nil {
		r.Error = err.Error()
	}
	l.mu.Lock()
	*dst = r
	l.mu.Unlock()
}

// Maintain prunes, checks and test-restores the repository on the disk that
// is inserted (ADR 0014). Only the backup store can prune.
func (l *Store) Maintain(ctx context.Context, u *Maintenance) {
	m, ok := l.marker()
	if !ok {
		err := errors.New("no backup disk is inserted")
		l.log.Warn("pruning failed", "error", err)
		l.record(&l.prune, err)
		l.log.Warn("restore test failed", "error", err)
		l.record(&l.restoreTest, err)
		return
	}
	err := u.Prune(ctx)
	if err == nil {
		err = u.Check(ctx)
	}
	if err != nil {
		l.log.Warn("pruning failed", "disk", m.Label, "error", err)
	} else {
		l.log.Info("pruning done", "disk", m.Label, "snapshots", u.snapshotCount(ctx, u.Repo, nil))
	}
	l.record(&l.prune, err)
	n, err := u.ProveRestore(ctx)
	if err != nil {
		l.log.Warn("restore test failed", "disk", m.Label, "workload", u.ProveWorkload, "error", err)
	} else {
		l.log.Info("restore test done", "disk", m.Label, "workload", u.ProveWorkload, "files", n)
	}
	l.record(&l.restoreTest, err)
}

// CopyToCloud copies the backups on the inserted disk to the cloud.
func (l *Store) CopyToCloud(ctx context.Context, u *Maintenance) {
	m, ok := l.marker()
	err := errors.New("no backup disk is inserted")
	if ok {
		err = u.CopyToCloud(ctx)
	}
	if err != nil {
		l.log.Warn("cloud copy failed", "bucket", u.Cloud.Bucket, "error", err)
	} else {
		l.log.Info("cloud copy done", "bucket", u.Cloud.Bucket, "disk", m.Label)
	}
	l.record(&l.cloud, err)
}

// schedule runs f at each time that next gives, until ctx is cancelled.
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

func (l *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cn := clientName(r)
	if !slices.Contains(l.clients, cn) {
		l.log.Warn("denied client", "client", cn, "from", r.RemoteAddr)
		http.Error(w, "the client certificate may not send backups here", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/v1/status" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(l.Status())
		return
	}
	m, ok := l.marker()
	if !ok {
		l.log.Warn("no backup disk", "client", cn)
		http.Error(w, "no backup disk is inserted in the backup host", http.StatusServiceUnavailable)
		return
	}
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	l.rest.ServeHTTP(sw, r)
	if sw.code == http.StatusForbidden && (r.Method == http.MethodDelete || r.Method == http.MethodPost) {
		// Only additions are allowed. Whoever tries to delete or overwrite
		// a backup should show up in socd (ADR 0014).
		l.log.Warn("denied deletion of backup", "client", cn, "disk", m.Label, "method", r.Method, "path", r.URL.Path)
	}
}

// Service is the backup store. It reads config.json, tls.crt and tls.key
// (server certificate) and ca.crt (the company CA, for the client certificates).
var Service = svc.Service{
	Name:        "backuplager",
	Description: "receives backups to the backup disk, additions only",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":443"
		}
		if len(cfg.Clients) == 0 {
			return errors.New("no clients given")
		}
		caPEM, err := env.File("ca.crt")
		if err != nil {
			return fmt.Errorf("the company CA is missing: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("ca.crt contains no certificate")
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
			env.Log.Warn("no backup disk is inserted; backups fail until a prepared disk is inserted")
		}
		pw := filepath.Join(env.ConfigDir, "restic-password")
		if _, err := os.Stat(pw); err != nil {
			env.Log.Warn("the repository password is missing; no pruning, no restore test and no cloud copy")
		} else {
			u := &Maintenance{Restic: "/restic", Repo: filepath.Join(DiskDir, RepoName), Password: pw, Tmp: "/tmp",
				ProveWorkload: cfg.ProveWorkload, Cloud: cfg.Cloud}
			if u.ProveWorkload == "" {
				u.ProveWorkload = "ldap"
			}
			// Pruning and test Sunday 03.00, after the night's backup.
			go schedule(ctx, func(now time.Time) time.Time { return nextAt(now, 3, 0, time.Sunday, true) },
				func(ctx context.Context) { l.Maintain(ctx, u) })
			if cfg.Cloud != nil {
				ak, err1 := env.File("s3-access-key")
				sk, err2 := env.File("s3-secret-key")
				if err := errors.Join(err1, err2); err != nil {
					return fmt.Errorf("the cloud copy's keys are missing: %w", err)
				}
				u.CloudEnv = []string{"AWS_ACCESS_KEY_ID=" + strings.TrimSpace(string(ak)), "AWS_SECRET_ACCESS_KEY=" + strings.TrimSpace(string(sk))}
				// The cloud copy 05.00 every night, after the night's backup.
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
		env.Log.Info("the backup store is listening", "address", cfg.Listen, "clients", strings.Join(cfg.Clients, ","))
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	},
}
