package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/backupstore"
	"github.com/clbi/emergencycompany/internal/services/mail"
	"github.com/clbi/emergencycompany/internal/version"
)

// backupWorkloads are the workloads with data that cannot be rebuilt
// (ADR 0014). DHCP leases and Windows media are not included. The Git
// server holds the environment repo (ADR 0022) and the CCCP server's database
// the audit history (ADR 0017). The CCCP server's own directory only has the
// vulnerability database, over 1 GB that it downloads again, and nobody can open
// the server while that is read. The intranet has its settings
// and the receiver the packages other networks have sent (ADR 0029). The mail
// server has the mailboxes and the webmail people's settings (ADR 0032), and
// the web application firewall what it has learned, its rules and blocks (ADR 0035).
var backupWorkloads = []string{"ldap", "pki", "idp", "valv", "vpn", "mattermost", "mattermost-db",
	"filserver", "sambaad", "klient", "socd", "git", cccpDB, "intranet", intakeWorkload,
	mail.ServerWorkload, mail.RoundcubeWorkload, wafWorkload}

// conductorWorkload is the conductor's own state in the backup.
const conductorWorkload = "dirigent"

// defaultBackupTime is when the backup runs every night.
const defaultBackupTime = "01:00"

// backupRunner takes the nightly backup.
type backupRunner struct {
	env *Env
	log *slog.Logger
	mu  sync.Mutex // one run at a time
	// poll is how often the hosts' backup is followed.
	poll time.Duration
	// selfBackup backs up the conductor's state; replaced in the tests.
	selfBackup func(ctx context.Context) backupstatus.Backup
	// rescheduled wakes Run when the time has changed.
	rescheduled chan struct{}
}

func newBackupRunner(env *Env, log *slog.Logger) *backupRunner {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	r := &backupRunner{env: env, log: log, poll: 30 * time.Second, rescheduled: make(chan struct{}, 1)}
	r.selfBackup = r.backupSelf
	return r
}

// enabled is true when the backup store is deployed.
func (r *backupRunner) enabled() bool {
	_, err := os.Stat(filepath.Join(r.env.StateDir, backupStoreFile))
	return err == nil
}

// nextBackup is the next time the clock shows hh:mm.
func nextBackup(now time.Time, at string) time.Time {
	var hh, mm int
	if _, err := fmt.Sscanf(at, "%d:%d", &hh, &mm); err != nil {
		hh, mm = 1, 0
	}
	t := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
	if !t.After(now) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// schedule is the time of the nightly backup.
func (r *backupRunner) schedule() string {
	if r.env.Backup != nil {
		if s := r.env.Backup.Get().Schedule; s != "" {
			return s
		}
	}
	return defaultBackupTime
}

// Run waits until the time (default 01.00) every night and takes a backup.
func (r *backupRunner) Run(ctx context.Context) {
	for {
		t := time.NewTimer(time.Until(nextBackup(time.Now(), r.schedule())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-r.rescheduled:
			t.Stop()
			continue
		case <-t.C:
		}
		if r.enabled() {
			if err := r.RunOnce(ctx); err != nil {
				r.log.Warn("the nightly backup could not start", "error", err)
			}
		}
	}
}

// RunOnce backs up all hosts and the conductor now.
func (r *backupRunner) RunOnce(ctx context.Context) error {
	if !r.mu.TryLock() {
		return errors.New("a backup is already running")
	}
	defer r.mu.Unlock()
	env := r.env
	if !r.enabled() {
		return errors.New("the backup store is not deployed yet")
	}
	// The company runs again; the copy of the cloud copy is no longer needed.
	if err := env.finishRestore(r.log); err != nil {
		r.log.Warn("could not remove the copy of the cloud copy", "error", err)
	}
	req, err := r.request()
	if err != nil {
		return err
	}
	plan, clients := env.backupPlan(ctx, r.log)
	if env.Backup != nil {
		if err := env.Backup.Enable(defaultBackupTime, plan); err != nil {
			return err
		}
	}
	r.log.Info("backup starting", "hosts", len(clients))
	var wg sync.WaitGroup
	for host, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hreq := req
			cert, key, err := env.companyClientCertFor(ctx, host)
			if err != nil {
				r.failHost(host, plan[host], err)
				return
			}
			hreq.Cert, hreq.Key = cert, key
			for _, n := range plan[host] {
				hreq.Workloads = append(hreq.Workloads, agentapi.BackupWorkload{Name: n})
			}
			r.runHost(ctx, host, c, hreq)
		}()
	}
	self := r.selfBackup(ctx)
	r.record(self)
	wg.Wait()
	// The data moved services left behind is deleted after 30 days (ADR 0024).
	env.purgeMoved(ctx, r.log, time.Now())
	return nil
}

// backupPlan is which workloads to include, per host, and the clients for
// the hosts.
func (env *Env) backupPlan(ctx context.Context, log *slog.Logger) (map[string][]string, map[string]*agentapi.Client) {
	plan := map[string][]string{conductorWorkload: {conductorWorkload}}
	clients := map[string]*agentapi.Client{}
	apps := env.appsWithData(ctx)
	for _, h := range env.Hosts.List() {
		c, err := env.Hosts.Client(h.Name)
		if err != nil {
			log.Warn("the host cannot be reached for backup", "host", h.Name, "error", err)
			continue
		}
		list, err := c.List(ctx)
		if err != nil {
			log.Warn("the host cannot be reached for backup", "host", h.Name, "error", err)
			continue
		}
		var names []string
		for _, w := range list {
			if slices.Contains(backupWorkloads, w.Name) || apps[w.Name] {
				names = append(names, w.Name)
			}
		}
		if len(names) > 0 {
			slices.Sort(names)
			plan[h.Name] = names
			clients[h.Name] = c
		}
	}
	return plan, clients
}

// request is what is the same for all hosts.
func (r *backupRunner) request() (agentapi.BackupRequest, error) {
	env := r.env
	var conn backupStoreConn
	raw, err := os.ReadFile(filepath.Join(env.StateDir, backupStoreFile))
	if err == nil {
		err = json.Unmarshal(raw, &conn)
	}
	if err != nil {
		return agentapi.BackupRequest{}, err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return agentapi.BackupRequest{}, err
	}
	pw, err := env.backupPassword()
	if err != nil {
		return agentapi.BackupRequest{}, err
	}
	return agentapi.BackupRequest{
		Repository:  "rest:" + conn.URL + "/" + backupstore.RepoName + "/",
		Password:    pw,
		CA:          string(caPEM),
		PlanVersion: version.Version,
	}, nil
}

func (r *backupRunner) record(b backupstatus.Backup) {
	if r.env.Backup != nil {
		if err := r.env.Backup.RecordBackup(b); err != nil {
			r.log.Warn("the backup result could not be saved", "error", err)
		}
	}
}

func (r *backupRunner) failHost(host string, names []string, err error) {
	r.log.Warn("backup failed", "host", host, "error", err)
	for _, n := range names {
		r.record(backupstatus.Backup{Host: host, Workload: n, Time: time.Now().UTC(), Error: err.Error()})
	}
}

// runHost starts the backup on a host and waits until it is done.
func (r *backupRunner) runHost(ctx context.Context, host string, c *agentapi.Client, req agentapi.BackupRequest) {
	names := make([]string, 0, len(req.Workloads))
	for _, w := range req.Workloads {
		names = append(names, w.Name)
	}
	st, err := r.backupAndWait(ctx, c, req)
	if err != nil {
		if ctx.Err() == nil {
			r.failHost(host, names, err)
		}
		return
	}
	seen := map[string]bool{}
	for _, res := range st.Results {
		seen[res.Name] = true
		r.record(backupstatus.Backup{Host: host, Workload: res.Name, Time: res.Finished, OK: res.State == agentapi.BackupDone,
			Error: res.Detail, Files: res.FilesChanged, Bytes: res.Bytes, Snapshot: res.Snapshot})
	}
	for _, n := range names {
		if !seen[n] {
			r.record(backupstatus.Backup{Host: host, Workload: n, Time: time.Now().UTC(), Error: "the host reported no backup"})
		}
	}
}

// backupAndWait starts the backup on a host and waits until it is done.
func (r *backupRunner) backupAndWait(ctx context.Context, c *agentapi.Client, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	st, err := c.StartBackup(ctx, req)
	if err != nil {
		return st, err
	}
	deadline := time.Now().Add(12 * time.Hour)
	for st.State == agentapi.BackupRunning {
		if time.Now().After(deadline) {
			return st, errors.New("the backup did not finish in twelve hours")
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(r.poll):
		}
		if s, err := c.Backup(ctx); err == nil {
			st = s
		}
	}
	return st, nil
}

// backupSelf backs up the conductor's state with restic against the
// backup store.
func (r *backupRunner) backupSelf(ctx context.Context) backupstatus.Backup {
	b := backupstatus.Backup{Host: conductorWorkload, Workload: conductorWorkload}
	err := r.env.withRestic(ctx, func(repo string, env []string, flags []string) error {
		args := append(append([]string{"-r", repo}, flags...), "--json", "backup", "--host", conductorWorkload,
			"--tag", "vard:"+conductorWorkload, "--tag", "arbetslast:"+conductorWorkload, "--tag", "plan:"+version.Version,
			// The log buffer is large and is already in socd.
			"--exclude", filepath.Join(r.env.StateDir, "logg"), r.env.StateDir)
		cmd := exec.CommandContext(ctx, "restic", args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.Output()
		if err != nil {
			msg := ""
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				msg = strings.TrimSpace(string(ee.Stderr))
			}
			return fmt.Errorf("restic backup: %v: %s", err, msg)
		}
		// The last line is the summary.
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		var sum struct {
			FilesNew, FilesChanged int64
			DataAdded              int64
			SnapshotID             string
		}
		_ = json.Unmarshal([]byte(lines[len(lines)-1]), &struct {
			FilesNew     *int64  `json:"files_new"`
			FilesChanged *int64  `json:"files_changed"`
			DataAdded    *int64  `json:"data_added"`
			SnapshotID   *string `json:"snapshot_id"`
		}{&sum.FilesNew, &sum.FilesChanged, &sum.DataAdded, &sum.SnapshotID})
		b.Files, b.Bytes, b.Snapshot = sum.FilesNew+sum.FilesChanged, sum.DataAdded, sum.SnapshotID
		return nil
	})
	b.Time = time.Now().UTC()
	if err != nil {
		b.Error = err.Error()
		r.log.Warn("backup failed", "workload", conductorWorkload, "error", err)
	} else {
		b.OK = true
		r.log.Info("backup done", "workload", conductorWorkload, "files_changed", b.Files, "bytes", b.Bytes)
	}
	return b
}

// withRestic gives the repository's address, environment and flags for
// restic against the backup store with the conductor's client certificate.
func (env *Env) withRestic(ctx context.Context, f func(repo string, environ, flags []string) error) error {
	var conn backupStoreConn
	raw, err := os.ReadFile(filepath.Join(env.StateDir, backupStoreFile))
	if err == nil {
		err = json.Unmarshal(raw, &conn)
	}
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	pw, err := env.backupPassword()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ec-restic-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	files := map[string]string{
		"ca.crt":     string(caPEM),
		"klient.pem": env.Secrets.value("socd.klient.dirigent.crt") + "\n" + env.Secrets.value("socd.klient.dirigent.key"),
		"losenord":   pw + "\n",
	}
	for n, v := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600); err != nil {
			return err
		}
	}
	// The backup store's certificate also covers its IP address, so the
	// conductor does not need the company's DNS.
	repo := "rest:" + conn.URL + "/" + backupstore.RepoName + "/"
	return f(repo, []string{"RESTIC_PASSWORD_FILE=" + filepath.Join(dir, "losenord")},
		[]string{"--cacert", filepath.Join(dir, "ca.crt"), "--tls-client-cert", filepath.Join(dir, "klient.pem"), "--no-cache"})
}

// companyClientCertFor is the host's client certificate from the company's
// PKI, the same as for socd. It was created in the socd step.
func (env *Env) companyClientCertFor(_ context.Context, host string) (string, string, error) {
	c, k := env.Secrets.value("socd.klient."+host+".crt"), env.Secrets.value("socd.klient."+host+".key")
	if c == "" || k == "" {
		return "", "", fmt.Errorf("the host %s has no client certificate from the company PKI yet", host)
	}
	return c, k, nil
}

// backupNowAPI starts a backup right away from the Backup page.
func (r *backupRunner) backupNowAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !r.enabled() {
			httpjson.Write(w, http.StatusConflict, map[string]string{"error": "the backup store is not deployed yet"})
			return
		}
		if !r.mu.TryLock() {
			httpjson.Write(w, http.StatusConflict, map[string]string{"error": "a backup is already running"})
			return
		}
		r.mu.Unlock()
		go func() {
			if err := r.RunOnce(context.WithoutCancel(context.Background())); err != nil {
				r.log.Warn("the backup could not start", "error", err)
			}
		}()
		httpjson.Write(w, http.StatusAccepted, map[string]string{"state": "startad"})
	})
}

// scheduleAPI changes the time from the Backup page.
func (r *backupRunner) scheduleAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Time string `json:"time"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<10)).Decode(&body); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		if err := r.env.Backup.SetSchedule(body.Time); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		select {
		case r.rescheduled <- struct{}{}:
		default:
		}
		at := r.schedule()
		r.log.Info("backup time changed", "time", at)
		httpjson.Write(w, http.StatusOK, map[string]string{"time": at})
	})
}
