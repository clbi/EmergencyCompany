// Package vardbackup backs up a host's workloads with restic to
// the backup store (see ADR 0014). Each workload gets its own snapshot,
// tagged with host, workload and the conductor's plan version.
package hostbackup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/oldnames"
	"github.com/clbi/emergencycompany/internal/runtime"
)

// DefaultRestic is restic in the services' root directory on the USB stick.
const DefaultRestic = runtime.DefaultServiceRootfs + "/restic"

// ErrBusy means that a backup is already running.
var ErrBusy = errors.New("a backup is already running")

// MethodFor chooses the way to back up by the workload's name: Postgres and
// Samba AD with their own tools, the file server without pause and the rest with pause.
func MethodFor(name string) agentapi.BackupMethod {
	switch {
	case strings.HasPrefix(name, agentapi.AppPrefix):
		// The company's own apps (ADR 0026), whatever they are called.
		return agentapi.BackupPause
	case strings.HasSuffix(name, "-db"):
		return agentapi.BackupPgDump
	case name == "sambaad":
		return agentapi.BackupSamba
	case oldnames.Workload(name) == "fileserver":
		return agentapi.BackupLive
	}
	return agentapi.BackupPause
}

// Backup takes backups, one at a time.
type Backup struct {
	// Restic is the path to restic. Empty means DefaultRestic, or restic
	// in PATH if it does not exist.
	Restic string
	// Container is podman (default) or docker.
	Container string
	// Runtime is used to list the workloads and see whether they run.
	Runtime runtime.Runtime
	// DataRoot is the host agent's directory for workloads (<name>/data).
	DataRoot string
	// StateDir is the host agent's directory; restic has its cache there.
	StateDir string
	// Hostname tags the backups. Empty means os.Hostname.
	Hostname string
	// Timeout is the longest time for a workload. Default is six hours.
	// restic retries if the backup store does not answer, so without a limit
	// a backup can hang until the next night.
	Timeout time.Duration
	Log     *slog.Logger

	mu     sync.Mutex
	status agentapi.BackupStatus
	// restoring is true while a restore is running (see Restore).
	restoring bool
}

// Status returns the state of the latest backup.
func (b *Backup) Status() agentapi.BackupStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.status
	s.Results = append([]agentapi.WorkloadBackup(nil), s.Results...)
	return s
}

// Start checks the request and takes the backup in the background.
func (b *Backup) Start(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	if err := validate(req); err != nil {
		return agentapi.BackupStatus{}, err
	}
	b.mu.Lock()
	if b.status.State == agentapi.BackupRunning || b.restoring {
		b.mu.Unlock()
		return agentapi.BackupStatus{}, ErrBusy
	}
	b.status = agentapi.BackupStatus{State: agentapi.BackupRunning, Started: time.Now().UTC()}
	s := b.status
	b.mu.Unlock()
	go b.run(context.WithoutCancel(ctx), req)
	return s, nil
}

// Run takes the backup and waits until it is done.
func (b *Backup) Run(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	if _, err := b.Start(ctx, req); err != nil {
		return agentapi.BackupStatus{}, err
	}
	for {
		if s := b.Status(); s.State != agentapi.BackupRunning {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return b.Status(), ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func validate(req agentapi.BackupRequest) error {
	switch {
	case req.Repository == "":
		return errors.New("repository missing")
	case req.Password == "":
		return errors.New("the repository's password is missing")
	case (req.Cert == "") != (req.Key == ""):
		return errors.New("the client certificate needs both certificate and key")
	case strings.ContainsAny(req.PlanVersion, ", \t\n"):
		return fmt.Errorf("invalid plan version %q", req.PlanVersion)
	}
	for _, w := range req.Workloads {
		if err := runtime.ValidateName(w.Name); err != nil {
			return err
		}
		switch w.Method {
		case "", agentapi.BackupPause, agentapi.BackupLive, agentapi.BackupPgDump, agentapi.BackupSamba:
		default:
			return fmt.Errorf("unknown way to back up %q for %s", w.Method, w.Name)
		}
	}
	return nil
}

func (b *Backup) log() *slog.Logger {
	if b.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return b.Log
}

func (b *Backup) restic() string {
	if b.Restic != "" {
		return b.Restic
	}
	if _, err := os.Stat(DefaultRestic); err == nil {
		return DefaultRestic
	}
	return "restic"
}

func (b *Backup) container() string {
	if b.Container == "" {
		return "podman"
	}
	return b.Container
}

func (b *Backup) dataDir(name string) string {
	root := b.DataRoot
	if root == "" {
		root = runtime.DefaultDataRoot
	}
	return filepath.Join(root, name, "data")
}

func (b *Backup) finish(results []agentapi.WorkloadBackup, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.status.Finished = time.Now().UTC()
	b.status.Results = results
	b.status.State = agentapi.BackupDone
	if err != nil {
		b.status.State = agentapi.BackupFailed
		b.status.Results = append(results, agentapi.WorkloadBackup{State: agentapi.BackupFailed, Detail: err.Error()})
		return
	}
	for _, r := range results {
		if r.State == agentapi.BackupFailed {
			b.status.State = agentapi.BackupFailed
		}
	}
}

func (b *Backup) run(ctx context.Context, req agentapi.BackupRequest) {
	env, cleanup, err := b.environment(req)
	if err != nil {
		b.log().Error("backup failed", "error", err)
		b.finish(nil, err)
		return
	}
	defer cleanup()
	list := req.Workloads
	if len(list) == 0 {
		if list, err = b.all(ctx); err != nil {
			b.log().Error("backup failed", "error", err)
			b.finish(nil, err)
			return
		}
	}
	var results []agentapi.WorkloadBackup
	for _, w := range list {
		if w.Method == "" {
			w.Method = MethodFor(w.Name)
		}
		start := time.Now()
		timeout := b.Timeout
		if timeout <= 0 {
			timeout = 6 * time.Hour
		}
		wctx, cancel := context.WithTimeout(ctx, timeout)
		r, err := b.one(wctx, env, req, w)
		cancel()
		r.Name, r.Method, r.Finished = w.Name, w.Method, time.Now().UTC()
		r.Seconds = r.Finished.Sub(start).Round(time.Millisecond).Seconds()
		if err != nil {
			r.State, r.Detail = agentapi.BackupFailed, err.Error()
			b.log().Error("backup failed", "workload", w.Name, "method", string(w.Method), "error", err)
		} else {
			r.State = agentapi.BackupDone
			b.log().Info("backup done", "workload", w.Name, "method", string(w.Method), "files_changed", r.FilesChanged,
				"bytes", r.Bytes, "snapshot", r.Snapshot, "seconds", r.Seconds)
		}
		results = append(results, r)
	}
	b.finish(results, nil)
}

// all lists the containers that have a data directory.
func (b *Backup) all(ctx context.Context) ([]agentapi.BackupWorkload, error) {
	if b.Runtime == nil {
		return nil, errors.New("no workloads given")
	}
	ws, err := b.Runtime.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []agentapi.BackupWorkload
	for _, w := range ws {
		if w.Kind != agentapi.Container {
			continue
		}
		if fi, err := os.Stat(b.dataDir(w.Name)); err == nil && fi.IsDir() {
			out = append(out, agentapi.BackupWorkload{Name: w.Name})
		}
	}
	return out, nil
}

// environment writes passwords and certificates to a temporary directory
// that only root can read, and gives restic's environment variables.
func (b *Backup) environment(req agentapi.BackupRequest) ([]string, func(), error) {
	dir, err := os.MkdirTemp("", "ec-backup-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	write := func(name, content string) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, []byte(content), 0o600)
	}
	cache := filepath.Join(b.StateDir, "restic-cache")
	if b.StateDir == "" {
		cache = filepath.Join(dir, "cache")
	}
	// The host agent's own environment comes along, since restic starts podman
	// for pg_dump, but no restic settings from outside.
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "RESTIC_") && !strings.HasPrefix(e, "HOME=") {
			env = append(env, e)
		}
	}
	env = append(env,
		"HOME="+dir,
		"RESTIC_REPOSITORY="+req.Repository,
		"RESTIC_CACHE_DIR="+cache,
		"RESTIC_PROGRESS_FPS=0.01",
	)
	p, err := write("losenord", req.Password)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	env = append(env, "RESTIC_PASSWORD_FILE="+p)
	if req.CA != "" {
		if p, err = write("ca.crt", req.CA); err != nil {
			cleanup()
			return nil, nil, err
		}
		env = append(env, "RESTIC_CACERT="+p)
	}
	if req.Cert != "" {
		// restic wants certificate and key in the same file.
		if p, err = write("klient.pem", strings.TrimSpace(req.Cert)+"\n"+strings.TrimSpace(req.Key)+"\n"); err != nil {
			cleanup()
			return nil, nil, err
		}
		env = append(env, "RESTIC_TLS_CLIENT_CERT="+p)
	}
	return env, cleanup, nil
}

func (b *Backup) hostname() string {
	if b.Hostname != "" {
		return b.Hostname
	}
	h, _ := os.Hostname()
	return h
}

// one backs up a workload.
func (b *Backup) one(ctx context.Context, env []string, req agentapi.BackupRequest, w agentapi.BackupWorkload) (agentapi.WorkloadBackup, error) {
	dir := b.dataDir(w.Name)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return agentapi.WorkloadBackup{}, fmt.Errorf("the workload has no data directory (%s)", dir)
	}
	ctr := runtime.Prefix + w.Name
	args := []string{"backup", "--json", "--host", b.hostname(),
		"--tag", "vard:" + b.hostname(), "--tag", "arbetslast:" + w.Name}
	if req.PlanVersion != "" {
		args = append(args, "--tag", "plan:"+req.PlanVersion)
	}
	switch w.Method {
	case agentapi.BackupLive:
		args = append(args, dir)
	case agentapi.BackupPause:
		resume, err := b.pause(ctx, w.Name)
		if err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		defer resume()
		args = append(args, dir)
	case agentapi.BackupPgDump:
		// restic creates no snapshot if pg_dump fails.
		args = append(args, "--stdin-filename", w.Name+".sql", "--stdin-from-command", "--",
			b.container(), "exec", ctr, "sh", "-c", `pg_dump --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB"`)
	case agentapi.BackupSamba:
		out := filepath.Join(dir, "backup")
		if err := os.RemoveAll(out); err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		if err := os.MkdirAll(out, 0o700); err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		defer func() { _ = os.RemoveAll(out) }()
		if msg, err := b.exec(ctx, b.container(), "exec", ctr, "samba-tool", "domain", "backup", "offline",
			"--targetdir=/data/backup", "--configfile=/data/samba/etc/smb.conf"); err != nil {
			return agentapi.WorkloadBackup{}, fmt.Errorf("samba-tool domain backup offline: %s", msg)
		}
		args = append(args, out)
	}
	return b.resticBackup(ctx, env, args)
}

// pause pauses the container if it runs. resume starts it again.
func (b *Backup) pause(ctx context.Context, name string) (func(), error) {
	if b.Runtime != nil {
		s, err := b.Runtime.Get(ctx, name)
		if err != nil && !errors.Is(err, runtime.ErrNotFound) {
			return nil, err
		}
		if err != nil || s.State != agentapi.Running {
			return func() {}, nil // if it stands still, the data is already consistent
		}
	}
	ctr := runtime.Prefix + name
	if msg, err := b.exec(ctx, b.container(), "pause", ctr); err != nil {
		return nil, fmt.Errorf("pausa %s: %s", ctr, msg)
	}
	return func() {
		// Always started again, even if the backup was interrupted.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if msg, err := b.exec(uctx, b.container(), "unpause", ctr); err != nil {
			b.log().Error("could not start the container after the backup", "workload", name, "error", msg)
		}
	}, nil
}

func (b *Backup) exec(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return msg, err
	}
	return "", nil
}

// summary is restic's summary in --json mode.
type summary struct {
	MessageType  string `json:"message_type"`
	FilesNew     int64  `json:"files_new"`
	FilesChanged int64  `json:"files_changed"`
	DataAdded    int64  `json:"data_added"`
	SnapshotID   string `json:"snapshot_id"`
	Error        struct {
		Message string `json:"message"`
	} `json:"error"`
	Item string `json:"item"`
}

func (b *Backup) resticBackup(ctx context.Context, env []string, args []string) (agentapi.WorkloadBackup, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, b.restic(), args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	var r agentapi.WorkloadBackup
	var warnings []string
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var m summary
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.MessageType {
		case "summary":
			r.FilesChanged = m.FilesNew + m.FilesChanged
			r.Bytes = m.DataAdded
			r.Snapshot = m.SnapshotID
		case "error":
			if len(warnings) < 3 {
				warnings = append(warnings, strings.TrimSpace(m.Item+": "+m.Error.Message))
			}
		}
	}
	if runErr != nil {
		var ee *exec.ExitError
		// Code 3: the snapshot was created but some files could not be read.
		if errors.As(runErr, &ee) && ee.ExitCode() == 3 && r.Snapshot != "" {
			r.Detail = "some files could not be read: " + strings.Join(warnings, "; ")
			return r, nil
		}
		msg := lastLines(stderr.String(), 3)
		if msg == "" {
			msg = runErr.Error()
		}
		return r, fmt.Errorf("restic: %s", msg)
	}
	if r.Snapshot == "" {
		return r, errors.New("restic created no snapshot")
	}
	return r, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}
