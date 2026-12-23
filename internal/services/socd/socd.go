// Package socd runs Claes' socd (github.com/clbi/proxmoxsoc) as a built-in
// service: log reception (syslog over TLS with client certificates), rules,
// alerts and web interface. socd is built separately and is /socd in
// the services' root directory; this service starts it with the company's
// certificates (ADR 0004 and 0009).
package socd

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration (/etc/ec/config.json). The certificates
// are next to it: tls.crt and tls.key (socd's own), ca.crt (the CA that
// the senders' client certificates must come from, also used to reach the
// sign-in service), web-password (bcrypt) and oidc-secret (when OIDC is set).
type Config struct {
	// Syslog is the address for syslog over TLS, for example 10.20.0.15:6514.
	Syslog string `json:"syslog"`
	// UDP receives unencrypted syslog from devices that cannot do TLS, for
	// example access points and switches. Empty turns it off.
	UDP string `json:"udp,omitempty"`
	// Web is the web interface's address, for example 10.20.0.15:443.
	Web string `json:"web,omitempty"`
	// Origin is the address the users browse to. Without OIDC it turns on
	// socd's own passkeys.
	Origin string `json:"origin,omitempty"`
	// OIDC is sign-in via the identity service. socd's own passkeys are then
	// off, so that an account disabled in the directory has no way in.
	OIDC *OIDC `json:"oidc,omitempty"`
	// RetentionDays is how long events are kept (default 90).
	RetentionDays int `json:"retentionDays,omitempty"`
	// WAF is the web application firewall that socd shows and controls (ADR
	// 0035). The token is in the file waf-token.
	WAF string `json:"waf,omitempty"`
}

// OIDC is socd's client in the identity service. The client secret is in the
// file oidc-secret.
type OIDC struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientID"`
	// Groups lists the groups whose members may sign in.
	Groups []string `json:"groups"`
}

// CallbackPath is where the identity service sends the browser back.
const CallbackPath = "/oidc/callback"

// Binary is the socd program. EC_SOCD_BIN overrides it, for tests.
const Binary = "/socd"

// Service is socd as a built-in service.
var Service = svc.Service{
	Name:        "socd",
	Description: "logging, rules and alerts (socd)",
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
		if err := connectWAF(cfg.WAF, env); err != nil {
			return err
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

// connectWAF writes how socd reaches the web application firewall, or removes
// it. socd reads the file when it starts; its page for connecting a WAF writes
// the same file, so a change made there lasts until the next start.
func connectWAF(url string, env *svc.Env) error {
	path := filepath.Join(env.DataDir, "waf.json")
	if url == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	token, err := env.File("waf-token")
	if err != nil {
		return err
	}
	ca, err := env.File("ca.crt")
	if err != nil {
		return err
	}
	b, err := json.Marshal(map[string]string{"url": url, "token": strings.TrimSpace(string(token)), "ca": string(ca)})
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

//go:embed rules/*.yml
var rulesFS embed.FS

// RulesDir is the directory under socd's rule directory where the base rules are put.
// It is rewritten at every start; own rules are put next to it.
const RulesDir = "emergencycompany"

// InstallRules puts the base rules in dir/emergencycompany and removes
// old base rules that no longer exist.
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

// Args gives the arguments to `socd serve`.
func Args(cfg Config, configDir, dataDir string) ([]string, error) {
	if _, _, err := net.SplitHostPort(cfg.Syslog); err != nil {
		return nil, fmt.Errorf("invalid syslog address %q", cfg.Syslog)
	}
	for _, a := range []string{cfg.UDP, cfg.Web} {
		if a == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(a); err != nil {
			return nil, fmt.Errorf("invalid address %q", a)
		}
	}
	if cfg.Origin != "" {
		if u, err := url.Parse(cfg.Origin); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
			return nil, fmt.Errorf("invalid origin %q, give for example https://soc.exempel.se", cfg.Origin)
		}
	}
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = 90
	}
	if cfg.RetentionDays < 1 {
		return nil, errors.New("retentionDays must be at least 1")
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
		"-rules", filepath.Join(dataDir, "rules"),
		"-ha-webhook-file", filepath.Join(dataDir, "ha-webhook"),
		"-retention-days", strconv.Itoa(cfg.RetentionDays),
	}
	o := cfg.OIDC
	if o == nil {
		return append(args, "-web-origin", cfg.Origin), nil
	}
	if o.Issuer == "" || o.ClientID == "" || len(o.Groups) == 0 || cfg.Origin == "" {
		return nil, errors.New("OIDC needs an origin, issuer, client and at least one group")
	}
	return append(args,
		"-oidc-origin", cfg.Origin,
		"-oidc-issuer", o.Issuer,
		"-oidc-client-id", o.ClientID,
		"-oidc-client-secret-file", etc("oidc-secret"),
		"-oidc-ca", etc("ca.crt"),
		"-oidc-groups", strings.Join(o.Groups, ",")), nil
}
