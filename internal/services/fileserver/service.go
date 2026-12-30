// Package fileserver is the company's file server: Samba as a standalone SMB server
// with a share per group in the directory, a shared share and
// home directories. Users, groups and NT hashes are synced from the directory, so
// the same sign-in works regardless of Windows join (see ADR 0013).
// The service runs with ec-svc mounted in the Samba image.
package fileserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration. In /etc/ec there are also tls.crt and
// tls.key (client certificate with the name fileserver) and ca.crt (the conductor's
// CA) for the directory.
type Config struct {
	// IP is the address the file server listens on.
	IP string `json:"ip"`
	// Directory is the directory's admin API, for example https://10.20.0.1:7389.
	Directory string `json:"katalog"`
	// Workgroup is the workgroup shown to the clients, default FORETAG.
	Workgroup string `json:"workgroup,omitempty"`
	// NetBIOSName is the server's short name, default FILER.
	NetBIOSName string `json:"netbiosName,omitempty"`
	// SyncInterval is the time between syncs in seconds, default 60.
	SyncInterval int `json:"syncInterval,omitempty"`
}

func (c *Config) validate() error {
	if _, err := netip.ParseAddr(c.IP); err != nil {
		return errors.New("ip is missing or invalid")
	}
	if c.Directory == "" {
		return errors.New("katalog is missing")
	}
	if c.Workgroup == "" {
		c.Workgroup = "FORETAG"
	}
	if c.NetBIOSName == "" {
		c.NetBIOSName = "FILER"
	}
	if len(c.Workgroup) > 15 || len(c.NetBIOSName) > 15 {
		return errors.New("workgroup and netbiosName may be at most 15 characters")
	}
	if c.SyncInterval <= 0 {
		c.SyncInterval = 60
	}
	return nil
}

// Service is the file server.
var Service = svc.Service{
	Name:        "fileserver",
	Description: "file server (SMB) with a share per group in the directory",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	client, err := directoryClient(env)
	if err != nil {
		return err
	}
	fs, err := newServer(cfg, Layout{Data: env.DataDir, Etc: "/etc"}, env.Log)
	if err != nil {
		return err
	}
	fetch := func(ctx context.Context) (ldap.SyncData, error) { return fetchSync(ctx, client, cfg.Directory) }

	// The first sync is done before smbd starts, so that the users exist. If
	// the directory does not answer, the file server starts anyway, with what was synced earlier.
	if err := fs.syncOnce(ctx, fetch); err != nil {
		env.Log.Warn("the sync from the directory failed", "error", err)
	}
	if _, err := os.Stat(fs.layout.conf()); err != nil {
		if err := fs.writeConf(nil); err != nil {
			return err
		}
	}
	smbd := make(chan error, 1)
	fs.started = true
	go func() { smbd <- runSmbd(ctx, fs.layout.conf(), env.Log) }()
	env.Log.Info("the file server is running", "address", cfg.IP)

	tick := time.NewTicker(time.Duration(cfg.SyncInterval) * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-smbd:
			return fmt.Errorf("smbd avslutades: %w", err)
		case <-tick.C:
		}
		if err := fs.syncOnce(ctx, fetch); err != nil {
			env.Log.Warn("the sync from the directory failed", "error", err)
		}
	}
}

// server keeps the file server's files in step with the directory.
type server struct {
	cfg    Config
	layout Layout
	log    *slog.Logger
	now    func() time.Time
	reload func(ctx context.Context) error

	sysPasswd, sysGroup []string
	sysNames            map[string]bool

	// What was last logged, so that the same thing is not logged every minute.
	shares  map[string]bool
	started bool
	synced  bool
	skipped map[string]string
	missing map[string]bool
}

func newServer(cfg Config, l Layout, log *slog.Logger) (*server, error) {
	pw, err := os.ReadFile(filepath.Join(l.Etc, "passwd"))
	if err != nil {
		return nil, err
	}
	gr, err := os.ReadFile(filepath.Join(l.Etc, "group"))
	if err != nil {
		return nil, err
	}
	s := &server{cfg: cfg, layout: l, log: log, now: time.Now, sysNames: map[string]bool{}}
	var names map[string]bool
	s.sysPasswd, names = systemEntries(pw)
	for n := range names {
		s.sysNames[n] = true
	}
	s.sysGroup, names = systemEntries(gr)
	for n := range names {
		s.sysNames[n] = true
	}
	// personal is written by the file server itself.
	var kept []string
	for _, line := range s.sysGroup {
		if !strings.HasPrefix(line, staffGroup+":") {
			kept = append(kept, line)
		}
	}
	s.sysGroup = kept
	delete(s.sysNames, staffGroup)
	s.reload = func(ctx context.Context) error {
		_, err := ExecRunner(ctx, "smbcontrol", "--configfile="+l.conf(), "smbd", "reload-config")
		return err
	}
	for _, d := range []string{l.samba(), filepath.Join(l.samba(), "private"), filepath.Join(l.samba(), "run"),
		filepath.Join(l.samba(), "lock"), filepath.Join(l.samba(), "state"), filepath.Join(l.samba(), "cache")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	// The users must be able to traverse /data to the shares.
	for _, d := range []string{l.Data, l.shares(), filepath.Join(l.shares(), "hem")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o755); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// syncOnce fetches the directory and writes accounts, passwords, directories and
// Samba's configuration.
func (s *server) syncOnce(ctx context.Context, fetch func(context.Context) (ldap.SyncData, error)) error {
	cache := filepath.Join(s.layout.samba(), "katalog.json")
	data, fetchErr := fetch(ctx)
	if fetchErr == nil {
		b, err := json.Marshal(data)
		if err == nil {
			err = writeFile(cache, b, 0o600)
		}
		if err != nil {
			return err
		}
	} else {
		// The container may have been restarted without accounts in /etc/passwd. Then
		// the latest sync is used until the directory answers.
		if s.synced {
			return fetchErr
		}
		b, err := os.ReadFile(cache)
		if err != nil {
			return fetchErr
		}
		if err := json.Unmarshal(b, &data); err != nil {
			return errors.Join(fetchErr, err)
		}
	}
	s.synced = true
	if err := s.apply(data); err != nil {
		return err
	}
	return fetchErr
}

// apply writes accounts, passwords, directories and Samba's configuration.
func (s *server) apply(data ldap.SyncData) error {
	w := plan(data, s.sysNames)
	s.logSkipped(w.Skipped)

	if err := writeFile(filepath.Join(s.layout.Etc, "group"), groupFile(s.sysGroup, w), 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.layout.Etc, "passwd"), passwdFile(s.sysPasswd, w, s.layout), 0o644); err != nil {
		return err
	}
	pw, missing := smbpasswdFile(w, s.now())
	if err := writeFile(s.layout.smbpasswd(), pw, 0o600); err != nil {
		return err
	}
	s.logMissing(missing)

	var errs []error
	errs = append(errs, s.ensureDir(filepath.Join(s.layout.shares(), "gemensam"), 0, staffGID, os.ModeSetgid|0o770))
	for _, u := range w.Users {
		dir := s.layout.home(u.UID)
		if err := s.setAside(dir, u.UIDNumber, func(st *syscall.Stat_t) uint32 { return st.Uid }); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, s.ensureDir(dir, u.UIDNumber, staffGID, 0o700))
	}
	for _, sh := range w.Shares {
		dir := filepath.Join(s.layout.shares(), sh.Name)
		if err := s.setAside(dir, sh.GID, func(st *syscall.Stat_t) uint32 { return st.Gid }); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, s.ensureDir(dir, 0, sh.GID, os.ModeSetgid|0o770))
	}
	if err := s.writeConf(w.Shares); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// writeConf writes smb.conf and asks smbd to reload it if it has changed.
func (s *server) writeConf(shares []Share) error {
	conf := smbConf(s.cfg, s.layout, shares)
	old, _ := os.ReadFile(s.layout.conf())
	if bytes.Equal(old, conf) {
		return nil
	}
	if err := writeFile(s.layout.conf(), conf, 0o644); err != nil {
		return err
	}
	now := map[string]bool{}
	for _, sh := range shares {
		now[sh.Name] = true
		if s.started && !s.shares[sh.Name] {
			s.log.Info("share created", "share", sh.Name)
		}
	}
	for n := range s.shares {
		if s.started && !now[n] {
			s.log.Info("share removed, the files remain", "share", n,
				"directory", filepath.Join(s.layout.shares(), n))
		}
	}
	s.shares = now
	if !s.started {
		return nil // smbd reads the configuration when it starts
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.reload(ctx); err != nil {
		s.log.Warn("smbd could not reload the configuration", "error", err)
	}
	return nil
}

// setAside moves a directory that belongs to an earlier user or group with the
// same name to previous, so that the new one starts with an empty directory. A name
// can be given to somebody else, but the directory never uses a number again
// (ADR 0043). owner picks the number to compare. If the move fails, the directory
// must be left as it is: its permissions still keep the new user or group out.
func (s *server) setAside(path string, number int, owner func(*syscall.Stat_t) uint32) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: the owner is unknown", path)
	}
	old := int(owner(st))
	// Other numbers are not from the directory: ensureDir was interrupted.
	if old == number || old < firstID || old > lastID {
		return nil
	}
	rel, err := filepath.Rel(s.layout.shares(), path)
	if err != nil {
		return err
	}
	target := filepath.Join(s.layout.previous(), fmt.Sprintf("%s-%d", rel, old))
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("%s belongs to number %d and cannot be moved: %s already exists", path, old, target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	if err := os.Rename(path, target); err != nil {
		return err
	}
	s.log.Info("the name has a new owner, the earlier files are set aside", "name", rel, "number", old, "directory", target)
	return nil
}

// ensureDir creates the directory and sets owner and permissions. Data is
// never removed, not even when a group or user disappears.
func (s *server) ensureDir(path string, uid, gid int, mode os.FileMode) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(path, uid, gid); err != nil && os.Geteuid() == 0 {
		return err
	}
	return os.Chmod(path, mode)
}

func (s *server) logSkipped(skipped map[string]string) {
	for n, why := range skipped {
		if s.skipped[n] != why {
			s.log.Warn("skipping a name from the directory", "name", n, "reason", why)
		}
	}
	s.skipped = skipped
}

func (s *server) logMissing(missing []string) {
	now := map[string]bool{}
	for _, uid := range missing {
		now[uid] = true
		if !s.missing[uid] {
			s.log.Warn("the user cannot sign in to the file server until the password is set again in the directory", "uid", uid)
		}
	}
	s.missing = now
}

// writeFile writes atomically.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".ny"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fetchSync(ctx context.Context, client *http.Client, base string) (ldap.SyncData, error) {
	var data ldap.SyncData
	// Without plain-text passwords: the pending passwords are Samba AD's.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/sync?losenord=nej", nil)
	if err != nil {
		return data, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return data, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return data, fmt.Errorf("the directory answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	err = json.NewDecoder(resp.Body).Decode(&data)
	return data, err
}

func directoryClient(env *svc.Env) (*http.Client, error) {
	crt, err1 := env.File("tls.crt")
	key, err2 := env.File("tls.key")
	ca, err3 := env.File("ca.crt")
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("certificate for the directory is missing: %w", err)
	}
	cert, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("ca.crt is invalid")
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}}}, nil
}

// runSmbd runs smbd in the foreground and turns its output into
// log events.
func runSmbd(ctx context.Context, conf string, log *slog.Logger) error {
	cmd := exec.CommandContext(ctx, "smbd", "--foreground", "--no-process-group", "--debug-stdout", "--configfile="+conf)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	log.Info("smbd started", "pid", cmd.Process.Pid)
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		auditLine(log, sc.Text())
	}
	return cmd.Wait()
}

// ExecRunner runs a command and includes its error output in the error.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return stdout.Bytes(), fmt.Errorf("%s: %s: %w", name, msg, err)
	}
	return stdout.Bytes(), nil
}
