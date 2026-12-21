// Package socd kör Claes socd (github.com/clbi/proxmoxsoc) som en inbyggd
// tjänst: loggmottagning (syslog över TLS med klientcertifikat), regler,
// larm och webbgränssnitt. socd byggs separat och ligger som /socd i
// tjänsternas rotkatalog; den här tjänsten startar den med företagets
// certifikat (ADR 0004 och 0009).
package socd

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration (/etc/ec/config.json). Certifikaten
// ligger bredvid: tls.crt och tls.key (socd:s eget), ca.crt (CA:n som
// avsändarnas klientcertifikat ska komma från) och web-password (bcrypt).
type Config struct {
	// Syslog är adressen för syslog över TLS, till exempel 10.20.0.15:6514.
	Syslog string `json:"syslog"`
	// UDP tar emot okrypterad syslog från enheter som inte klarar TLS, till
	// exempel accesspunkter och switchar. Tomt stänger av den.
	UDP string `json:"udp,omitempty"`
	// Web är webbgränssnittets adress, till exempel 10.20.0.15:443.
	Web string `json:"web,omitempty"`
	// Origin är adressen användarna surfar till; den slår på passkeys.
	Origin string `json:"origin,omitempty"`
	// RetentionDays är hur länge händelser sparas (standard 90).
	RetentionDays int `json:"retentionDays,omitempty"`
}

// Binary är socd-programmet. EC_SOCD_BIN skriver över det, för tester.
const Binary = "/socd"

// Service är socd som inbyggd tjänst.
var Service = svc.Service{
	Name:        "socd",
	Description: "loggning, regler och larm (socd)",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		args, err := Args(cfg, env.ConfigDir, env.DataDir)
		if err != nil {
			return err
		}
		if err := InstallRules(filepath.Join(env.DataDir, "rules")); err != nil {
			return fmt.Errorf("installera grundreglerna: %w", err)
		}
		bin := os.Getenv("EC_SOCD_BIN")
		if bin == "" {
			bin = Binary
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		env.Log.Info("starting socd", "syslog", cfg.Syslog, "web", cfg.Web, "udp", cfg.UDP)
		err = cmd.Run()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			err = errors.New("socd avslutades")
		}
		return fmt.Errorf("socd: %w", err)
	},
}

//go:embed rules/*.yml
var rulesFS embed.FS

// RulesDir är katalogen under socd:s regelkatalog där grundreglerna läggs.
// Den skrivs om vid varje start; egna regler läggs bredvid.
const RulesDir = "emergencycompany"

// InstallRules lägger grundreglerna i dir/emergencycompany och tar bort
// gamla grundregler som inte längre finns.
func InstallRules(dir string) error {
	target := filepath.Join(dir, RulesDir)
	if err := os.MkdirAll(target, 0o750); err != nil {
		return err
	}
	entries, err := rulesFS.ReadDir("rules")
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, e := range entries {
		b, err := rulesFS.ReadFile("rules/" + e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(target, e.Name()), b, 0o640); err != nil {
			return err
		}
		keep[e.Name()] = true
	}
	old, err := os.ReadDir(target)
	if err != nil {
		return err
	}
	for _, e := range old {
		if !keep[e.Name()] {
			if err := os.Remove(filepath.Join(target, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// Args ger argumenten till `socd serve`.
func Args(cfg Config, configDir, dataDir string) ([]string, error) {
	if _, _, err := net.SplitHostPort(cfg.Syslog); err != nil {
		return nil, fmt.Errorf("ogiltig syslog-adress %q", cfg.Syslog)
	}
	for _, a := range []string{cfg.UDP, cfg.Web} {
		if a == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(a); err != nil {
			return nil, fmt.Errorf("ogiltig adress %q", a)
		}
	}
	if cfg.Origin != "" {
		if u, err := url.Parse(cfg.Origin); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
			return nil, fmt.Errorf("ogiltigt ursprung %q, ange till exempel https://soc.exempel.se", cfg.Origin)
		}
	}
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = 90
	}
	if cfg.RetentionDays < 1 {
		return nil, errors.New("retentionDays måste vara minst 1")
	}
	etc := func(n string) string { return filepath.Join(configDir, n) }
	args := []string{"serve",
		"-data", dataDir,
		"-tls", cfg.Syslog,
		"-cert", etc("tls.crt"), "-key", etc("tls.key"),
		"-client-ca", etc("ca.crt"),
		"-udp", cfg.UDP,
		"-web", cfg.Web,
		"-web-password-file", etc("web-password"),
		"-web-origin", cfg.Origin,
		"-rules", filepath.Join(dataDir, "rules"),
		"-ha-webhook-file", filepath.Join(dataDir, "ha-webhook"),
		"-retention-days", strconv.Itoa(cfg.RetentionDays),
	}
	return args, nil
}
