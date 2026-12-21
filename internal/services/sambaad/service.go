// Package sambaad kör Samba AD som domänkontrollant för Windows-datorerna
// och synkar användare, grupper och lösenord från katalogen (se ADR 0008).
// Tjänsten körs med ec-svc inmonterad i en avbild där Samba finns.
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

// Config är tjänstens konfiguration. I /etc/ec finns också
// admin-password och join-password, samt tls.crt, tls.key (klientcertifikat
// med namnet sambaad) och ca.crt (dirigentens CA) för katalogen.
type Config struct {
	// Realm är AD-domänen, till exempel ad.exempel.se.
	Realm string `json:"realm"`
	// NetBIOS är domänens korta namn, högst 15 tecken, till exempel EXEMPEL.
	NetBIOS string `json:"netbios"`
	// HostName är domänkontrollantens namn, standard dc1.
	HostName string `json:"hostName,omitempty"`
	// IP är adressen som Samba lyssnar på.
	IP string `json:"ip"`
	// DNSForwarder får frågor utanför AD-zonen, till exempel företagets DNS.
	DNSForwarder string `json:"dnsForwarder,omitempty"`
	// Katalog är katalogens admin-API, till exempel https://10.20.0.2:7389.
	Katalog string `json:"katalog"`
	// SyncInterval är tid mellan synkar i sekunder, standard 60.
	SyncInterval int `json:"syncInterval,omitempty"`
	// FileServer skapar utdelningarna gemensam och hem.
	FileServer bool `json:"fileServer,omitempty"`
}

// Service är Samba AD-tjänsten.
var Service = svc.Service{
	Name:        "sambaad",
	Description: "Samba AD för Windows med användare från katalogen",
	Run:         run,
}

func (c *Config) validate() error {
	switch {
	case c.Realm == "" || !strings.Contains(c.Realm, "."):
		return errors.New("realm saknas")
	case c.NetBIOS == "" || len(c.NetBIOS) > 15:
		return errors.New("netbios saknas eller är längre än 15 tecken")
	case c.IP == "":
		return errors.New("ip saknas")
	case c.Katalog == "":
		return errors.New("katalog saknas")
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
		return fmt.Errorf("admin-password saknas: %w", err)
	}
	joinPw, err := env.File("join-password")
	if err != nil {
		return fmt.Errorf("join-password saknas: %w", err)
	}
	client, err := katalogClient(env)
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
		// Synken börjar om från början så att användare som lagts till
		// eller ändrats sedan backupen kommer med.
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
			_ = os.RemoveAll(s.Dir) // försök igen från början vid nästa start
			return err
		}
		if err := s.CreateJoinAccount(ctx, strings.TrimSpace(string(joinPw))); err != nil {
			return fmt.Errorf("anslutningskontot: %w", err)
		}
	}
	if err := s.SetJoinPassword(ctx, strings.TrimSpace(string(joinPw))); err != nil {
		return fmt.Errorf("anslutningskontots lösenord: %w", err)
	}
	if krb, err := s.Krb5Conf(); err == nil {
		_ = os.WriteFile("/etc/krb5.conf", krb, 0o644)
	}
	// Datorerna läser grupprinciper och inloggningsskript i sysvol och
	// netlogon, så katalogerna ovanför måste gå att gå igenom.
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
		if err := syncOnce(ctx, client, cfg.Katalog, s, st, statePath, env.Log); err != nil {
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

// syncOnce hämtar katalogen och gör ändringarna i Samba AD.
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
		return fmt.Errorf("katalogen svarade %s: %s", resp.Status, strings.TrimSpace(string(b)))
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

// fileServer sätter rättigheter på utdelningarna och skapar hemkataloger.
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
	// DA = Domain Admins, DU = Domain Users, SY = System. 0x1301bf är
	// ändra, 0x1200a9 är läsa och lista.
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

// runSamba kör samba i förgrunden och loggar dess utskrifter.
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
	// De sista raderna följer med felet om samba avslutas.
	var last []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			log.Debug(line, "källa", "samba")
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

// ExecRunner kör kommandon på riktigt. Lösenord på kommandoraden syns inte
// utanför containern, och felmeddelanden tar inte med dem.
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

// firstArgs ger kommandots första argument utan sådant som kan vara lösenord.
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
