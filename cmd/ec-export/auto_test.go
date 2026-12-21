package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/collector"
	"github.com/clbi/emergencycompany/internal/export"
)

func autoGuide(t *testing.T, dir string) *guide {
	g := newGuide(t.Context())
	g.collector = &collector.Collector{Dir: dir, Tool: "test", Read: func(context.Context, string, collector.Config) (*export.Bundle, error) {
		return export.New("test"), nil
	}}
	g.auto.Allowed = true
	g.turnOnSchedule = func(collector.Config) error { return nil }
	g.turnOffSchedule = g.collector.Remove
	return g
}

// The last step of the guide sets up the scheduled collection. The page
// never gets the secrets back, and leaving them alone keeps them.
func TestGuideAutomatic(t *testing.T) {
	dir, folder := filepath.Join(t.TempDir(), "collector"), t.TempDir()
	g := autoGuide(t, dir)
	c := startGuide(t, g)
	done := func() guideState {
		t.Helper()
		for range 200 {
			if s := c.do("GET", "api/state", nil, 200); !s.Auto.Running {
				return s
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the run never ended")
		return guideState{}
	}
	cfg := collector.Config{Time: "02:30", AD: &collector.AD{Server: "dc1", User: "reader", Password: "topsecret"}, Targets: collector.Targets{Folder: folder}}
	put := func(cfg collector.Config, pass string, want int) {
		t.Helper()
		c.do("PUT", "api/auto", map[string]any{"config": cfg, "passphrase": pass}, want)
	}
	put(cfg, "short", 400)
	put(cfg, "correct horse battery", 200)
	s := done()
	if !s.Auto.On || s.Auto.Config.AD.Password != hidden || len(s.Auto.Config.Key.Public) != 0 || s.Auto.Status.Targets["folder"].Error != "" {
		t.Fatalf("%+v", s.Auto)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "topsecret") {
		t.Fatal("the page got the password")
	}
	read := func(pass string) error {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(folder, done().Auto.Status.Package))
		if err != nil {
			t.Fatal(err)
		}
		_, err = export.Read(data, pass)
		return err
	}
	if err := read("correct horse battery"); err != nil {
		t.Fatal(err)
	}

	// Opened again on another day: the settings are there, and a change
	// without a new passphrase keeps the old one and the password.
	g = autoGuide(t, dir)
	if err := g.loadAuto(); err != nil {
		t.Fatal(err)
	}
	c = startGuide(t, g)
	cfg = c.do("GET", "api/state", nil, 200).Auto.Config
	cfg.Time = "03:30"
	time.Sleep(time.Second) // the packages are named by the second
	put(cfg, "", 200)
	done()
	saved, err := g.collector.Load()
	if err != nil || saved.AD.Password != "topsecret" || saved.Time != "03:30" {
		t.Fatalf("%+v %v", saved, err)
	}
	if err := read("correct horse battery"); err != nil {
		t.Fatal(err)
	}

	c.do("DELETE", "api/auto", nil, 200)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) || c.do("GET", "api/state", nil, 200).Auto.On {
		t.Fatalf("something is left: %v", err)
	}
}

func TestGuideAutomaticNeedsAdministrator(t *testing.T) {
	g := autoGuide(t, filepath.Join(t.TempDir(), "collector"))
	g.auto.Allowed = false
	c := startGuide(t, g)
	c.do("PUT", "api/auto", map[string]any{"config": collector.Config{Time: "02:30", Targets: collector.Targets{USB: true}}, "passphrase": "correct horse battery"}, 400)
}
