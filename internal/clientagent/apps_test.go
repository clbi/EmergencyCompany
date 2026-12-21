package clientagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestAppsDue(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ok, bad := clientapi.AppResult{Installed: true}, clientapi.AppResult{Error: "x"}
	in := &clientapi.Apps{IDs: []string{"A", "B"}, Upgrade: true, UpgradeHour: 3}
	at3 := time.Date(2026, 12, 22, 3, 10, 0, 0, time.UTC)
	both := map[string]clientapi.AppResult{"A": ok, "B": ok}
	oneBad := map[string]clientapi.AppResult{"A": ok, "B": bad}
	for name, c := range map[string]struct {
		st      appsState
		now     time.Time
		ids     []string
		upgrade bool
	}{
		"new computer":            {appsState{}, now, in.IDs, false},
		"new program":             {appsState{Results: map[string]clientapi.AppResult{"A": ok}, Tried: now}, now, []string{"B"}, false},
		"all installed":           {appsState{Results: both, Tried: now, Upgraded: now}, now.Add(time.Hour), nil, false},
		"failed just now":         {appsState{Results: oneBad, Tried: now, Upgraded: now}, now.Add(time.Minute), nil, false},
		"failed an hour ago":      {appsState{Results: oneBad, Tried: now, Upgraded: now}, now.Add(time.Hour), []string{"B"}, false},
		"failed many times":       {appsState{Results: oneBad, Tried: now, Upgraded: now, Failures: 5}, now.Add(2 * time.Hour), nil, false},
		"failed many, a day":      {appsState{Results: oneBad, Tried: now, Upgraded: now, Failures: 5}, now.Add(24 * time.Hour), []string{"B"}, false},
		"the hour for upgrades":   {appsState{Results: both, Tried: now, Upgraded: now}, at3, in.IDs, true},
		"already upgraded":        {appsState{Results: both, Tried: now, Upgraded: at3.Add(-5 * time.Minute)}, at3, nil, false},
		"off at night for a week": {appsState{Results: both, Tried: now, Upgraded: now}, now.Add(7 * 24 * time.Hour), in.IDs, true},
	} {
		if ids, up := appsDue(c.st, in, c.now); !slices.Equal(ids, c.ids) || up != c.upgrade {
			t.Errorf("%s: %v %v", name, ids, up)
		}
	}
	if ids, _ := appsDue(appsState{Results: both, Upgraded: now}, &clientapi.Apps{IDs: in.IDs}, at3); ids != nil {
		t.Errorf("upgraded although it is turned off: %v", ids)
	}
}

func TestApplyApps(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	sim := &Simulated{Dir: dir}
	a := &Agent{Dir: dir, Sys: sim, Now: func() time.Time { return now }}
	sum := sha256.Sum256([]byte("script"))
	in := &clientapi.Apps{IDs: []string{"Mozilla.Firefox", "Missing.App"}, Script: "script", SHA256: hex.EncodeToString(sum[:])}
	a.applyApps(context.Background(), in)
	a.appsWG.Wait()
	want := []clientapi.AppResult{{ID: "Missing.App", Error: "winget has no app with this id"}, {ID: "Mozilla.Firefox", Installed: true}}
	if got := a.appResults(); !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	if got := sim.state().Apps; !slices.Equal(got, []string{"Mozilla.Firefox"}) {
		t.Fatalf("installed %v", got)
	}

	// A program taken off the list is no longer reported.
	in.IDs = []string{"Mozilla.Firefox"}
	a.applyApps(context.Background(), in)
	a.appsWG.Wait()
	if got := a.appResults(); len(got) != 1 || !got[0].Installed {
		t.Fatalf("%+v", got)
	}

	// A script that was changed on the way is not run.
	in.IDs, in.Script = append(in.IDs, "7zip.7zip"), "other"
	a.applyApps(context.Background(), in)
	a.appsWG.Wait()
	if got := a.appResults(); len(got) != 2 || got[0].Installed || got[0].Error != "the install script's SHA-256 does not match" {
		t.Fatalf("%+v", got)
	}
}
