package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
)

func stepsText(s updateSteps) string {
	var out []string
	for _, x := range s {
		out = append(out, fmt.Sprintf("%s:%s=%s", x.Host, x.Text, x.State))
	}
	return strings.Join(out, "\n")
}

// The whole update is shown from the start, and what only the host knows after
// its new programs takes the place of the line that stood for it.
func TestStepsAreKnownFromTheStart(t *testing.T) {
	var order []string
	router := &staleHost{version: "v2026.12.14", s: agentapi.UpdateStatus{Apt: true}}
	v2 := &staleHost{version: "v2026.12.21", s: agentapi.UpdateStatus{Apt: true, PendingWorkloads: []string{"trasig"}}}
	m, _ := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.program = func() (programupdate.Bundle, *release.Manifest, bool) {
		return programupdate.Bundle{}, &release.Manifest{Version: "v2026.12.21"}, true
	}
	m.installSelf = func(context.Context, programupdate.Bundle) error { return nil }
	m.restartSelf = func() {}
	m.up = 20 * time.Millisecond
	var seen []string
	m.progress = func(s updateSteps, _ string) { seen = append(seen, stepsText(s)) }
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := `vard2:Restart trasig=waiting
router:Install v2026.12.21=waiting
router:Restart the services that use the programs=waiting
:Install v2026.12.21=waiting
:Restart the conductor=waiting`
	if seen[0] != first {
		t.Fatalf("at the start:\n%s", seen[0])
	}
	last := `vard2:Restart trasig=failed
router:Install v2026.12.21=done
router:Restart dns=done
router:Restart dhcp=done
:Install v2026.12.21=done
:Restart the conductor=running`
	if got := seen[len(seen)-1]; got != last {
		t.Fatalf("at the end:\n%s", got)
	}
}

func TestStoppedUpdateShowsWhere(t *testing.T) {
	var order []string
	router := &rebootHostFake{name: "router", required: true, order: &order}
	v2 := &rebootHostFake{name: "vard2", required: true, backup: []string{agentapi.BackupRunning}, order: &order}
	m, _ := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.backupWait = 0
	notes := map[string]bool{}
	m.progress = func(s updateSteps, _ string) {
		for _, x := range s {
			notes[x.Note] = true
		}
	}
	if err := m.RunOnce(context.Background()); err == nil {
		t.Fatal("not stopped")
	}
	if got := stepsText(m.steps); got != "vard2:Restart the machine=failed\nrouter:Restart the machine=waiting" {
		t.Fatalf("steps:\n%s", got)
	}
	if !notes["Waiting for the backup to finish"] || !strings.Contains(m.steps[0].Note, "backup did not finish") {
		t.Fatalf("notes: %v", notes)
	}
}

func TestUpdateSavedByAnotherProcess(t *testing.T) {
	for _, tc := range []struct{ name, last, steps, err string }{
		{"an older version", `{"started":"2026-12-29T05:00:00Z","from":"v2026.12.21","steps":["Restarting chat on the host router"]}`,
			":Restarting chat on the host router=done", ""},
		{"power lost", `{"started":"2026-12-29T05:00:00Z","from":"v2026.12.21","steps":[],"stages":[{"host":"router","text":"Restart chat","state":"running"},{"host":"router","text":"Restart dns","state":"waiting"}]}`,
			"router:Restart chat=failed\nrouter:Restart dns=waiting", "before the update was done"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, updatesFile), []byte(`{"ask":false,"last":`+tc.last+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		env, _ := updatesEnv(t, dir, &release.Client{}, "v2026.12.21")
		_, v := callUpdates(t, env, "GET", "/api/updates", "")
		if v.Ask || v.Last == nil || stepsText(v.Last.Steps) != tc.steps || (tc.err == "") != (v.Last.Error == "") || !strings.Contains(v.Last.Error, tc.err) {
			t.Errorf("%s: %+v", tc.name, v.Last)
		}
	}
}
