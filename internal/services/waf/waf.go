// Package waf runs Claes' SelfImprovingWAF
// (github.com/clbi/SelfImprovingWAF) as a built-in service: the web
// application firewall in front of the company's web services and own apps
// (ADR 0035). The WAF is built separately and is /waf in the services' root
// directory; this service writes its configuration and starts it.
package waf

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/clbi/emergencycompany/internal/svc"
)

// AdminPort is the WAF's admin API, which socd controls it through.
const AdminPort = "9180"

// Header is how the WAF shows the app proxies that a request comes from it.
const Header = "X-EC-Waf"

// Config is the service's configuration (/etc/ec/config.json). Next to it are
// tls.crt and tls.key for the admin API, ca.crt (the company CA, which the
// services' certificates come from), token (socd's token) and <domain>.crt and
// <domain>.key for each app.
type Config struct {
	// Address is the WAF's own address, for example 10.20.0.25.
	Address string `json:"address"`
	// Host is its name, for example waf.example.com.
	Host string `json:"host"`
	// ACME is the company CA's ACME directory, which the WAF renews the
	// certificates from.
	ACME string `json:"acme,omitempty"`
	// Networks are where the staff are: the company network and the VPN. Only
	// they reach an app's admin pages when socd has approved such a rule.
	Networks []string `json:"networks,omitempty"`
	Apps     []App    `json:"apps"`
}

// App is a service or an own app behind the WAF.
type App struct {
	// Name is the app's name in the WAF and in socd, for example chatt.
	Name string `json:"name"`
	// Domain is the name the users browse to.
	Domain string `json:"domain"`
	// Upstream is the address behind the WAF. It shows a certificate for Domain
	// from the company CA.
	Upstream string `json:"upstream"`
	// Mode is block, detect or off.
	Mode string `json:"mode"`
	// Secret is sent to the app proxy in Header.
	Secret string `json:"secret,omitempty"`
	// FreeText are fields that people write anything in, so that nothing is
	// looked for in them. A field in JSON is called json.<name>.
	FreeText []string `json:"freeText,omitempty"`
	// ExceptRules are core rules that the app's own traffic breaks.
	ExceptRules []int `json:"exceptRules,omitempty"`
	// ContentTypes are formats the app takes in besides forms, JSON and XML.
	// They are looked through as if they were forms.
	ContentTypes []string `json:"contentTypes,omitempty"`
	// Uploads are files, which are not looked through.
	Uploads []Upload `json:"uploads,omitempty"`
	// MaxBodyMB is the largest request except for Uploads. Zero is the WAF's own limit, 12.5 MB.
	MaxBodyMB int `json:"maxBodyMB,omitempty"`
	// NoExamples keeps values from the traffic out of the WAF's map.
	NoExamples bool `json:"noExamples,omitempty"`
	// Scan lets the WAF look through the app every day for pages that should
	// not be reachable.
	Scan bool `json:"scan,omitempty"`
}

// Upload is where an app takes in files of some content types. An empty path is
// the whole app.
type Upload struct {
	Path  string   `json:"path,omitempty"`
	Types []string `json:"types"`
}

// Binary is the WAF program. EC_WAF_BIN overrides it, for tests.
const Binary = "/waf"

// Service is the WAF as a built-in service.
var Service = svc.Service{
	Name:        "waf",
	Description: "web application firewall in front of the web services (SelfImprovingWAF)",
	Run:         run,
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	y, err := YAML(cfg, env.ConfigDir, env.DataDir)
	if err != nil {
		return err
	}
	// Uploads are inspected through temporary files, and the container's root
	// directory is read-only. What an earlier run left there is old.
	tmp := filepath.Join(env.DataDir, "tmp")
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	if err := linkCerts(cfg, env.ConfigDir, env.DataDir); err != nil {
		return err
	}
	path := filepath.Join(env.DataDir, "waf.yaml")
	if err := os.WriteFile(path, y, 0o600); err != nil {
		return err
	}
	bin := os.Getenv("EC_WAF_BIN")
	if bin == "" {
		bin = Binary
	}
	cmd := exec.CommandContext(ctx, bin, "-config", path)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	log := &logFilter{out: os.Stderr}
	cmd.Stdout, cmd.Stderr = log, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	env.Log.Info("starting the WAF", "address", cfg.Address, "apps", len(cfg.Apps))
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		err = errors.New("the WAF ended")
	}
	return fmt.Errorf("waf: %w", err)
}

// certDir is the directory with only the apps' certificates, which is what the
// WAF wants. It has links, so that the keys do not end up in the backup.
func certDir(dataDir string) string { return filepath.Join(dataDir, "certs") }

func linkCerts(cfg Config, configDir, dataDir string) error {
	dir := certDir(dataDir)
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, a := range cfg.Apps {
		for _, ext := range []string{".crt", ".key"} {
			if err := os.Symlink(filepath.Join(configDir, a.Domain+ext), filepath.Join(dir, a.Domain+ext)); err != nil {
				return err
			}
		}
	}
	return nil
}

// m keeps the YAML readable below.
type m = map[string]any

// YAML is the WAF's own configuration file.
func YAML(cfg Config, configDir, dataDir string) ([]byte, error) {
	if net.ParseIP(cfg.Address) == nil {
		return nil, fmt.Errorf("invalid address %q", cfg.Address)
	}
	if cfg.Host == "" {
		return nil, errors.New("the WAF's name is missing")
	}
	etc := func(n string) string { return filepath.Join(configDir, n) }
	tls := m{"certificate_dir": certDir(dataDir)}
	if cfg.ACME != "" {
		tls["directory_url"], tls["ca_file"] = cfg.ACME, etc("ca.crt")
	}
	var apps []m
	for _, a := range cfg.Apps {
		u, err := url.Parse(a.Upstream)
		if a.Name == "" || a.Domain == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("the app %q needs a domain and an https upstream", a.Name)
		}
		protection := m{"mode": a.Mode}
		var except []m
		if len(a.FreeText) > 0 {
			except = append(except, m{"params": a.FreeText})
		}
		if len(a.ExceptRules) > 0 {
			except = append(except, m{"rules": a.ExceptRules})
		}
		types := slices.Clone(a.ContentTypes)
		for _, u := range a.Uploads {
			except = append(except, m{"path": u.Path, "bodies": u.Types})
			types = append(types, u.Types...)
		}
		if len(except) > 0 {
			protection["exclusions"] = except
		}
		if len(types) > 0 {
			slices.Sort(types)
			protection["extra_content_types"] = slices.Compact(types)
		}
		if a.MaxBodyMB > 0 {
			protection["request_body_limit"] = a.MaxBodyMB << 20
		}
		app := m{"name": a.Name, "domains": []string{a.Domain}, "upstreams": []string{a.Upstream},
			"upstream_tls": m{"ca_file": etc("ca.crt"), "server_name": a.Domain},
			"protection":   protection, "scan": m{"enabled": a.Scan}}
		if len(cfg.Networks) > 0 {
			app["rules"] = m{"access_networks": cfg.Networks}
		}
		if a.NoExamples {
			app["learning"] = m{"examples_per_endpoint": -1}
		}
		if a.Secret != "" {
			app["headers"] = m{"request": m{"set": m{Header: a.Secret}}}
		}
		apps = append(apps, app)
	}
	return yaml.Marshal(m{
		"listen":   m{"http": net.JoinHostPort(cfg.Address, "80"), "https": net.JoinHostPort(cfg.Address, "443")},
		"tls":      tls,
		"data_dir": dataDir,
		"admin": m{
			"listen":        net.JoinHostPort(cfg.Address, AdminPort),
			"allowed_hosts": []string{cfg.Host},
			"clients":       []m{{"name": "socd", "token": m{"file": etc("token")}, "access": "operate"}},
			"tls":           m{"cert": etc("tls.crt"), "key": etc("tls.key")},
		},
		"apps": apps,
	})
}

// logFilter passes on the WAF's log to the container's, which the host agent
// sends to socd. It leaves out the ordinary requests, which are far too many:
// what is kept is what was refused or failed, and the sign-ins, since only the
// WAF knows which address they came from.
type logFilter struct {
	out  io.Writer
	rest []byte
}

func (f *logFilter) Write(b []byte) (int, error) {
	f.rest = append(f.rest, b...)
	for {
		n, line, err := bufio.ScanLines(f.rest, false)
		if err != nil || n == 0 {
			// A line this long is not one of the WAF's.
			if len(f.rest) > 1<<20 {
				f.rest = nil
			}
			return len(b), nil
		}
		if keep(line) {
			if _, err := f.out.Write(append(append([]byte{}, line...), '\n')); err != nil {
				return 0, err
			}
		}
		f.rest = f.rest[n:]
	}
}

func keep(line []byte) bool {
	var r struct {
		Msg    string `json:"msg"`
		App    string `json:"app"`
		Method string `json:"method"`
		Status int    `json:"status"`
	}
	if json.Unmarshal(line, &r) != nil || r.Msg != "request" {
		return true
	}
	return r.Status >= 400 || r.App == "id" && r.Method == "POST"
}
