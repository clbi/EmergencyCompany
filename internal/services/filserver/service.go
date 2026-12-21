// Package filserver är företagets filserver: Samba som fristående SMB-server
// med en utdelning per grupp i katalogen, en gemensam utdelning och
// hemkataloger. Användare, grupper och NT-hashar synkas från katalogen, så
// samma inloggning fungerar oavsett Windows-anslutning (se ADR 0013).
// Tjänsten körs med ec-svc inmonterad i Samba-avbilden.
package filserver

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
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration. I /etc/ec finns också tls.crt och
// tls.key (klientcertifikat med namnet filserver) och ca.crt (dirigentens
// CA) för katalogen.
type Config struct {
	// IP är adressen som filservern lyssnar på.
	IP string `json:"ip"`
	// Katalog är katalogens admin-API, till exempel https://10.20.0.1:7389.
	Katalog string `json:"katalog"`
	// Workgroup är arbetsgruppen som visas för klienterna, standard FORETAG.
	Workgroup string `json:"workgroup,omitempty"`
	// NetBIOSName är serverns korta namn, standard FILER.
	NetBIOSName string `json:"netbiosName,omitempty"`
	// SyncInterval är tid mellan synkar i sekunder, standard 60.
	SyncInterval int `json:"syncInterval,omitempty"`
}

func (c *Config) validate() error {
	if _, err := netip.ParseAddr(c.IP); err != nil {
		return errors.New("ip saknas eller är ogiltig")
	}
	if c.Katalog == "" {
		return errors.New("katalog saknas")
	}
	if c.Workgroup == "" {
		c.Workgroup = "FORETAG"
	}
	if c.NetBIOSName == "" {
		c.NetBIOSName = "FILER"
	}
	if len(c.Workgroup) > 15 || len(c.NetBIOSName) > 15 {
		return errors.New("workgroup och netbiosName får vara högst 15 tecken")
	}
	if c.SyncInterval <= 0 {
		c.SyncInterval = 60
	}
	return nil
}

// Service är filservern.
var Service = svc.Service{
	Name:        "filserver",
	Description: "filserver (SMB) med en utdelning per grupp i katalogen",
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
	client, err := katalogClient(env)
	if err != nil {
		return err
	}
	fs, err := newServer(cfg, Layout{Data: env.DataDir, Etc: "/etc"}, env.Log)
	if err != nil {
		return err
	}
	fetch := func(ctx context.Context) (ldap.SyncData, error) { return fetchSync(ctx, client, cfg.Katalog) }

	// Första synken görs innan smbd startar, så att användarna finns. Svarar
	// inte katalogen startar filservern ändå, med det som synkats tidigare.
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

// server håller filserverns filer i takt med katalogen.
type server struct {
	cfg    Config
	layout Layout
	log    *slog.Logger
	now    func() time.Time
	reload func(ctx context.Context) error

	sysPasswd, sysGroup []string
	sysNames            map[string]bool

	// Det som loggats senast, så att samma sak inte loggas varje minut.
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
	// personal skrivs av filservern själv.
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
	// Användarna måste kunna gå igenom /data till utdelningarna.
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

// syncOnce hämtar katalogen och skriver konton, lösenord, kataloger och
// Sambas konfiguration.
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
		// Containern kan ha startats om utan konton i /etc/passwd. Då
		// används den senaste synken tills katalogen svarar.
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

// apply skriver konton, lösenord, kataloger och Sambas konfiguration.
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
		errs = append(errs, s.ensureDir(s.layout.home(u.UID), u.UIDNumber, staffGID, 0o700))
	}
	for _, sh := range w.Shares {
		errs = append(errs, s.ensureDir(filepath.Join(s.layout.shares(), sh.Name), 0, sh.GID, os.ModeSetgid|0o770))
	}
	if err := s.writeConf(w.Shares); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// writeConf skriver smb.conf och ber smbd läsa om den om den ändrats.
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
		return nil // smbd läser konfigurationen när den startar
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.reload(ctx); err != nil {
		s.log.Warn("smbd could not reload the configuration", "error", err)
	}
	return nil
}

// ensureDir skapar katalogen och sätter ägare och rättigheter. Data tas
// aldrig bort, inte heller när en grupp eller användare försvinner.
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

// writeFile skriver atomärt.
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
	// Utan klartextlösenord: de väntande lösenorden är Samba AD:s.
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
		return data, fmt.Errorf("katalogen svarade %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	err = json.NewDecoder(resp.Body).Decode(&data)
	return data, err
}

func katalogClient(env *svc.Env) (*http.Client, error) {
	crt, err1 := env.File("tls.crt")
	key, err2 := env.File("tls.key")
	ca, err3 := env.File("ca.crt")
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("certifikat för katalogen saknas: %w", err)
	}
	cert, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("ca.crt är ogiltig")
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}}}, nil
}

// runSmbd kör smbd i förgrunden och gör om dess utskrifter till
// logghändelser.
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

// ExecRunner kör ett kommando och tar med dess felutskrift i felet.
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
