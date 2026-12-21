// Package sambaad runs Samba AD as the domain controller for the Windows computers
// and syncs users, groups and passwords from the directory (see ADR 0008).
// The service runs with ec-svc mounted in an image where Samba exists.
package sambaad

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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration. In /etc/ec there are also
// admin-password and join-password, and tls.crt, tls.key (client certificate
// with the name sambaad) and ca.crt (the conductor's CA) for the directory.
type Config struct {
	// Realm is the AD domain, for example ad.exempel.se.
	Realm string `json:"realm"`
	// NetBIOS is the domain's short name, at most 15 characters, for example EXEMPEL.
	NetBIOS string `json:"netbios"`
	// HostName is the domain controller's name, default dc1.
	HostName string `json:"hostName,omitempty"`
	// IP is the address Samba listens on.
	IP string `json:"ip"`
	// DNSForwarder gets queries outside the AD zone, for example the company DNS.
	DNSForwarder string `json:"dnsForwarder,omitempty"`
	// Directory is the directory's admin API, for example https://10.20.0.2:7389.
	Directory string `json:"katalog"`
	// SyncInterval is the time between syncs in seconds, default 60.
	SyncInterval int `json:"syncInterval,omitempty"`
	// FileServer creates the shares gemensam and hem.
	FileServer bool `json:"fileServer,omitempty"`
}

// Service is the Samba AD service.
var Service = svc.Service{
	Name:        "sambaad",
	Description: "Samba AD for Windows with users from the directory",
	Run:         run,
}

func (c *Config) validate() error {
	switch {
	case c.Realm == "" || !strings.Contains(c.Realm, "."):
		return errors.New("realm is missing")
	case c.NetBIOS == "" || len(c.NetBIOS) > 15:
		return errors.New("netbios is missing or longer than 15 characters")
	case c.IP == "":
		return errors.New("ip is missing")
	case c.Directory == "":
		return errors.New("katalog is missing")
	}
	if c.HostName == "" {
		c.HostName = "dc1"
	}
	if c.SyncInterval <= 0 {
		c.SyncInterval = 60
	}
	return nil
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	adminPw, err := env.File("admin-password")
	if err != nil {
		return fmt.Errorf("admin-password is missing: %w", err)
	}
	joinPw, err := env.File("join-password")
	if err != nil {
		return fmt.Errorf("join-password is missing: %w", err)
	}
	client, err := directoryClient(env)
	if err != nil {
		return err
	}

	s := &Samba{Dir: filepath.Join(env.DataDir, "samba"), Realm: cfg.Realm, Run: ExecRunner}
	if file := RestoreFile(filepath.Join(env.DataDir, RestoreDir)); file != "" && !s.Provisioned() {
		env.Log.Info("restoring the domain from backup", "file", filepath.Base(file))
		name, err := s.Restore(ctx, file, cfg.HostName, cfg.IP)
		if err != nil {
			return err
		}
		// The sync starts over from the beginning so that users that were added
		// or changed since the backup are included.
		if err := os.Remove(filepath.Join(env.DataDir, "synk.json")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.RemoveAll(filepath.Join(env.DataDir, RestoreDir)); err != nil {
			return err
		}
		env.Log.Info("the domain is restored", "domain_controller", name)
	}
	if !s.Provisioned() {
		env.Log.Info("creating the domain", "realm", strings.ToUpper(cfg.Realm), "netbios", cfg.NetBIOS)
		if err := s.Provision(ctx, ProvisionOptions{NetBIOS: cfg.NetBIOS, HostName: cfg.HostName, IP: cfg.IP,
			DNSForwarder: cfg.DNSForwarder, AdminPassword: strings.TrimSpace(string(adminPw))}); err != nil {
			_ = os.RemoveAll(s.Dir) // try again from the beginning at the next start
			return err
		}
		if err := s.CreateJoinAccount(ctx, strings.TrimSpace(string(joinPw))); err != nil {
			_ = os.RemoveAll(s.Dir) // the domain is new and unused; without the account every restart would fail
			return fmt.Errorf("the join account: %w", err)
		}
	}
	if err := s.SetJoinPassword(ctx, strings.TrimSpace(string(joinPw))); err != nil {
		return fmt.Errorf("the join account's password: %w", err)
	}
	if krb, err := s.Krb5Conf(); err == nil {
		_ = os.WriteFile("/etc/krb5.conf", krb, 0o644)
	}
	// The computers read group policies and logon scripts in sysvol and
	// netlogon, so the directories above must be traversable.
	if err := traversable(filepath.Join(s.Dir, "state", "sysvol")); err != nil {
		return fmt.Errorf("sysvol: %w", err)
	}
	shares := map[string]string{}
	if cfg.FileServer {
		shares = map[string]string{"gemensam": filepath.Join(env.DataDir, "utdelningar", "gemensam"),
			"hem": filepath.Join(env.DataDir, "utdelningar", "hem")}
		if err := s.AddShares(shares); err != nil {
			return fmt.Errorf("utdelningar: %w", err)
		}
	}

	sambaErr := make(chan error, 1)
	go func() { sambaErr <- runSamba(ctx, s, env.Log) }()

	statePath := filepath.Join(env.DataDir, "synk.json")
	st, err := LoadState(statePath)
	if err != nil {
		return err
	}
	f := &fileServer{s: s, shares: shares, log: env.Log}
	tick := time.NewTicker(time.Duration(cfg.SyncInterval) * time.Second)
	defer tick.Stop()
	for {
		if err := syncOnce(ctx, client, cfg.Directory, s, st, statePath, env.Log); err != nil {
			env.Log.Warn("the sync from the directory failed", "error", err)
		}
		f.ensure(ctx, st)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-sambaErr:
			return fmt.Errorf("samba avslutades: %w", err)
		case <-tick.C:
		}
	}
}

// syncOnce fetches the directory and makes the changes in Samba AD.
func syncOnce(ctx context.Context, client *http.Client, base string, s *Samba, st *State, statePath string, log *slog.Logger) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/sync", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("the directory answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var data ldap.SyncData
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return err
	}
	var firstErr error
	for _, op := range Plan(data, st) {
		if err := s.Do(ctx, op); err != nil {
			log.Warn("the change failed", "change", string(op.Kind), "name", op.Name, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		log.Info("synced", "change", string(op.Kind), "name", op.Name, "members", op.Members)
		st.Apply(op)
		if err := st.Save(statePath); err != nil {
			return err
		}
	}
	return firstErr
}

// fileServer sets permissions on the shares and creates home directories.
type fileServer struct {
	s      *Samba
	shares map[string]string
	log    *slog.Logger
	done   map[string]bool
}

func (f *fileServer) ensure(ctx context.Context, st *State) {
	if len(f.shares) == 0 {
		return
	}
	if f.done == nil {
		f.done = map[string]bool{}
	}
	// DA = Domain Admins, DU = Domain Users, SY = System. 0x1301bf is
	// modify, 0x1200a9 is read and list.
	acls := map[string]string{
		f.shares["gemensam"]: "O:DAG:DUD:P(A;OICI;FA;;;DA)(A;OICI;0x1301bf;;;DU)(A;OICI;FA;;;SY)",
		f.shares["hem"]:      "O:DAG:DUD:P(A;OICI;FA;;;DA)(A;;0x1200a9;;;DU)(A;OICI;FA;;;SY)",
	}
	for path, sddl := range acls {
		if f.done[path] {
			continue
		}
		if err := f.s.SetACL(ctx, path, sddl); err != nil {
			f.log.Warn("cannot set permissions", "directory", path, "error", err)
			continue
		}
		f.done[path] = true
	}
	for uid := range st.Users {
		home := filepath.Join(f.shares["hem"], uid)
		if f.done[home] {
			continue
		}
		sid, err := f.s.SID(ctx, uid)
		if err != nil {
			continue
		}
		if err := os.MkdirAll(home, 0o770); err != nil {
			f.log.Warn("cannot create a home directory", "uid", uid, "error", err)
			continue
		}
		sddl := fmt.Sprintf("O:%sG:DUD:P(A;OICI;FA;;;%s)(A;OICI;FA;;;DA)(A;OICI;FA;;;SY)", sid, sid)
		if err := f.s.SetACL(ctx, home, sddl); err != nil {
			f.log.Warn("cannot set permissions on a home directory", "uid", uid, "error", err)
			continue
		}
		f.done[home] = true
	}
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

// runSamba runs samba in the foreground and logs its output.
func runSamba(ctx context.Context, s *Samba, log *slog.Logger) error {
	cmd := exec.CommandContext(ctx, "samba", "--foreground", "--no-process-group", "--debug-stdout", "--configfile="+s.conf())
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
	log.Info("samba started", "pid", cmd.Process.Pid)
	// The last lines come along with the error if samba exits.
	var last []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			log.Debug(line, "source", "samba")
			if last = append(last, line); len(last) > 15 {
				last = last[1:]
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.Join(last, " | "))
	}
	return nil
}

// ExecRunner runs commands for real. Passwords on the command line are not visible
// outside the container, and error messages do not include them.
func ExecRunner(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %s", name, firstArgs(args), msg)
	}
	return stdout.Bytes(), nil
}

// firstArgs gives the command's first arguments without things that may be passwords.
func firstArgs(args []string) string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(out) == 3 {
			break
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}
