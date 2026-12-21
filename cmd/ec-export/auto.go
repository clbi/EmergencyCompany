package main

// Unattended collection (ADR 0029): the guide's last step sets it up, and
// the computer's scheduler runs `ec-export -collect` every day.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/clbi/emergencycompany/internal/collector"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/export/entra"
	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/version"
)

func newCollector() *collector.Collector {
	return &collector.Collector{Dir: collector.DefaultDir(), Read: readUnattended, Tool: version.Version}
}

// runCollect is one scheduled run.
func runCollect(ctx context.Context) error {
	st, err := newCollector().Run(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("the automatic collection is not set up; run ec-export without flags")
	}
	if st.Package != "" {
		say("%s", st.Package)
	}
	return err
}

// readUnattended reads a source without anyone to ask.
func readUnattended(ctx context.Context, source string, c collector.Config) (*export.Bundle, error) {
	o := options{say: say}
	switch source {
	case "ad":
		return collect(ctx, source, runRequest{Server: c.AD.Server, User: c.AD.User, Password: c.AD.Password, TLS: c.AD.TLS, Insecure: c.AD.Insecure}, o)
	case "entra":
		app := m365.AppCredentials{TenantID: c.Entra.Tenant, ClientID: c.Entra.ClientID, Secret: c.Entra.Secret}
		return entra.Export(ctx, &m365.Client{Token: app.TokenSource(nil, m365.LoginURL)}, func(s string) { say("  reading %s", s) })
	case "dhcp":
		return collect(ctx, source, runRequest{Server: c.DHCP.Server}, o)
	case "dns":
		return collect(ctx, source, runRequest{Zones: strings.Join(c.DNS.Zones, "\n")}, o)
	}
	return nil, fmt.Errorf("unknown source %q", source)
}

// autoState is what the guide shows about the automatic collection.
type autoState struct {
	// Allowed is false when the guide was not started as an administrator.
	Allowed bool `json:"allowed"`
	On      bool `json:"on"`
	// Config is without secrets.
	Config collector.Config `json:"config"`
	Status collector.Status `json:"status"`
	// Running is true while a run started from the guide is going on.
	Running bool `json:"running"`
}

// hidden stands for a secret that is saved but not shown.
const hidden = "••••••••"

func hide(s *string) {
	if *s != "" {
		*s = hidden
	}
}

func withoutSecrets(c collector.Config) collector.Config {
	c.Key = export.SealKey{}
	if c.AD != nil {
		v := *c.AD
		hide(&v.Password)
		c.AD = &v
	}
	if c.Entra != nil {
		v := *c.Entra
		hide(&v.Secret)
		c.Entra = &v
	}
	if c.Targets.S3 != nil {
		v := *c.Targets.S3
		hide(&v.SecretKey)
		c.Targets.S3 = &v
	}
	hide(&c.Targets.Intake)
	return c
}

// keepSecrets puts back the secrets that the page only had as hidden.
func keepSecrets(c *collector.Config, old collector.Config) {
	keep := func(s *string, old func() string) {
		if *s == hidden {
			*s = old()
		}
	}
	if c.AD != nil {
		keep(&c.AD.Password, func() string {
			if old.AD == nil {
				return ""
			}
			return old.AD.Password
		})
	}
	if c.Entra != nil {
		keep(&c.Entra.Secret, func() string {
			if old.Entra == nil {
				return ""
			}
			return old.Entra.Secret
		})
	}
	if c.Targets.S3 != nil {
		keep(&c.Targets.S3.SecretKey, func() string {
			if old.Targets.S3 == nil {
				return ""
			}
			return old.Targets.S3.SecretKey
		})
	}
	keep(&c.Targets.Intake, func() string { return old.Targets.Intake })
}

// loadAuto brings in what is set up on the computer, so that the guide
// starts with its documents. g.mu must not be held.
func (g *guide) loadAuto() error {
	if !g.auto.Allowed {
		return nil
	}
	cfg, err := g.collector.Load()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	docs, err := g.collector.Documents()
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.autoConfig, g.docs, g.company = cfg, docs, cfg.Company
	g.auto.On = true
	return nil
}

// autoNow is the state for the page. g.mu must be held.
func (g *guide) autoNow() autoState {
	s := g.auto
	if s.On {
		s.Config, s.Status = withoutSecrets(g.autoConfig), g.collector.Status()
	}
	return s
}

func (g *guide) setAuto(w http.ResponseWriter, r *http.Request) {
	data, ok := body(w, r, 1<<20)
	if !ok {
		return
	}
	var req struct {
		Config     collector.Config `json:"config"`
		Passphrase string           `json:"passphrase"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := g.turnOn(req.Config, req.Passphrase); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.runAuto()
	g.writeState(w)
}

func (g *guide) turnOn(cfg collector.Config, passphrase string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.auto.Allowed {
		return errors.New("start ec-export as an administrator to set up the automatic collection")
	}
	if g.auto.Running {
		return errors.New("wait until the collection that is running is done")
	}
	keepSecrets(&cfg, g.autoConfig)
	cfg.Key = g.autoConfig.Key
	if passphrase != "" || len(cfg.Key.Public) == 0 {
		if len([]rune(passphrase)) < 12 {
			return errors.New("the passphrase must have at least 12 characters")
		}
		k, err := export.NewSealKey(passphrase)
		if err != nil {
			return err
		}
		cfg.Key = k
	}
	if cfg.AD == nil && cfg.Entra == nil && cfg.DHCP == nil && cfg.DNS == nil && len(g.docs) == 0 {
		return errors.New("choose at least one source, or add a document")
	}
	if err := g.collector.Save(cfg, g.docs); err != nil {
		return err
	}
	if err := g.turnOnSchedule(cfg); err != nil {
		return err
	}
	g.autoConfig, g.auto.On = cfg, true
	return nil
}

// runAuto runs once in the background, so that errors show right away.
func (g *guide) runAuto() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auto.Running || !g.auto.On {
		return
	}
	g.auto.Running = true
	go func() {
		st, err := g.collector.Run(g.ctx)
		if err != nil {
			say("automatic collection: %v", err)
		} else {
			say("automatic collection: %s", st.Package)
		}
		g.mu.Lock()
		g.auto.Running = false
		g.mu.Unlock()
	}()
}

func (g *guide) removeAuto(w http.ResponseWriter, _ *http.Request) {
	g.mu.Lock()
	var err error
	switch {
	case g.auto.Running:
		err = errors.New("wait until the collection that is running is done")
	case g.auto.On:
		if err = g.turnOffSchedule(); err == nil {
			g.auto.On, g.autoConfig = false, collector.Config{}
		}
	}
	g.mu.Unlock()
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	g.writeState(w)
}
