package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
)

// fakeRelease serves a signed release with the programs and what is new.
func fakeRelease(t *testing.T, version string, changes []release.Changes) *release.Client {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	prog := []byte("programs")
	sum := sha256.Sum256(prog)
	man, _ := json.Marshal(release.Manifest{Version: version, Built: time.Now(), Changes: changes,
		Files: []release.File{{Name: programupdate.Artifact, Size: int64(len(prog)), SHA256: hex.EncodeToString(sum[:])}}})
	files := map[string][]byte{"/latest/download/manifest.json": man, "/latest/download/manifest.json.sig": release.Sign(priv, man),
		"/download/" + version + "/" + programupdate.Artifact: prog}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return &release.Client{BaseURL: srv.URL, Key: base64.StdEncoding.EncodeToString(pub)}
}

// fakeImages has a newer image for the chat after a pull.
type fakeImages struct{ pulled atomic.Bool }

func (f *fakeImages) Pull(context.Context) ([]agentapi.ImageCheck, error) {
	f.pulled.Store(true)
	return []agentapi.ImageCheck{{Image: "ghcr.io/x/chat", Workloads: []string{"chat"}, Changed: true},
		{Image: "ghcr.io/x/app", Workloads: []string{"app"}, Error: "cannot reach ghcr.io"}, {Workloads: []string{"dns"}}}, errors.New("cannot reach ghcr.io")
}

func (f *fakeImages) Pending(context.Context) ([]string, error) {
	if f.pulled.Load() {
		return []string{"chat"}, nil
	}
	return nil, nil
}

// updateHostFake is a host with a service waiting for a restart.
type updateHostFake struct {
	rebootHostFake
	backupState string
	restarted   []string
	wait        chan struct{}
}

func (f *updateHostFake) Info(context.Context) (agentapi.HostInfo, error) {
	return agentapi.HostInfo{Version: "v2026.12.21", Updates: &agentapi.UpdateStatus{Apt: true, PendingWorkloads: []string{"chat"}}}, nil
}

func (f *updateHostFake) Backup(context.Context) (agentapi.BackupStatus, error) {
	return agentapi.BackupStatus{State: f.backupState}, nil
}

func (f *updateHostFake) Restart(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	if f.wait != nil {
		<-f.wait
	}
	f.restarted = append(f.restarted, n)
	return agentapi.WorkloadStatus{Name: n, State: agentapi.Running}, nil
}

func updatesEnv(t *testing.T, dir string, c *release.Client, current string) (*Env, *maintenance) {
	t.Helper()
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	p := newProgramUpdates(dir, log)
	p.client, p.current = c, current
	p.staged, p.kernel = p.load()
	env := &Env{Hosts: reg, StateDir: dir, Programs: p}
	var order []string
	m, _ := testMaintenance(nil, agentapi.UpdateStatus{Apt: true}, &order)
	m.program = p.Staged
	env.Updates = newUpdater(env, m, log)
	env.Updates.poll = time.Millisecond
	return env, m
}

func callUpdates(t *testing.T, env *Env, method, path, body string) (int, updatesView) {
	t.Helper()
	rec := httptest.NewRecorder()
	env.Updates.api(context.Background(), func(*http.Request) string { return "anna" }).
		ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	var v updatesView
	if method == "GET" {
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatalf("%s: %v %s", path, err, rec.Body)
		}
	}
	return rec.Code, v
}

func waitUpdates(t *testing.T, env *Env, done func(updatesView) bool) updatesView {
	t.Helper()
	for range 500 {
		if _, v := callUpdates(t, env, "GET", "/api/updates", ""); done(v) {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("it never happened")
	return updatesView{}
}

func TestLookForUpdates(t *testing.T) {
	c := fakeRelease(t, "v2026.12.23", []release.Changes{
		{Version: "v2026.12.23", Changes: []string{"Updates page"}}, {Version: "v2026.12.22", Changes: []string{"Email"}},
		{Version: "v2026.12.21", Changes: []string{"Already installed"}}})
	env, _ := updatesEnv(t, t.TempDir(), c, "v2026.12.21")
	images := &hostagent.ImageUpdater{C: &fakeImages{}, Log: slog.New(slog.DiscardHandler)}
	var asked, polls atomic.Int32
	hoststest.Pair(t, env.Hosts, "router", &logRuntime{}, func() agentapi.HostInfo {
		s := agentapi.UpdateStatus{PendingWorkloads: images.Pending(context.Background())}
		if asked.Load() > 0 {
			s.Upgrading = polls.Add(1) < 5
			s.UpgradeError = "no space left on device"
		}
		return agentapi.HostInfo{Version: "v2026.12.21", Updates: &s}
	}, hostagent.WithImages(images), hostagent.WithSecurityUpdates(func() { asked.Add(1) }))

	if code, _ := callUpdates(t, env, "POST", "/api/updates/look", ""); code != http.StatusAccepted {
		t.Fatalf("look: %d", code)
	}
	v := waitUpdates(t, env, func(v updatesView) bool { return !v.Looking })
	if v.Available != "v2026.12.23" || v.Error != "" || len(v.Changes) != 2 || v.Changes[1].Version != "v2026.12.22" {
		t.Fatalf("found: %+v", v)
	}
	if h := v.Hosts[0]; !h.Online || len(h.Pending) != 1 || !strings.Contains(h.Note, "ghcr.io") ||
		h.Security == nil || h.Security.Upgrading || h.Security.UpgradeError == "" || asked.Load() != 1 {
		t.Fatalf("the host: %+v", h)
	}
	want := []component{
		{Name: releaseName, Parts: []string{"conductor", "host agent", "kernel", "dns"}, State: compNew, Detail: "v2026.12.23"},
		{Name: "ghcr.io/x/chat", Host: "router", Parts: []string{"chat"}, State: compNew},
		{Name: "ghcr.io/x/app", Host: "router", Parts: []string{"app"}, State: compFailed, Detail: "cannot reach ghcr.io"},
		{Name: securityName, Host: "router", State: compFailed, Detail: "no space left on device"},
	}
	if !reflect.DeepEqual(v.Components, want) {
		t.Fatalf("components: %+v", v.Components)
	}
	// They are still shown after a restart of the conductor.
	if u := newUpdater(env, env.Updates.maint, env.Updates.log); !reflect.DeepEqual(u.state.Components, want) {
		t.Fatalf("after a restart: %+v", u.state.Components)
	}
}

func TestAskBeforeUpdating(t *testing.T) {
	dir := t.TempDir()
	env, m := updatesEnv(t, dir, &release.Client{}, "v2026.12.21")
	h := &updateHostFake{}
	m.hosts = func() []namedHost { return []namedHost{{"router", true, h}} }

	choose := func(body string) {
		t.Helper()
		if code, _ := callUpdates(t, env, "PUT", "/api/updates/choice", body); code != http.StatusNoContent {
			t.Fatalf("%s: %d", body, code)
		}
	}
	choose(`{"ask":true}`)
	m.window(context.Background())
	if len(h.restarted) != 0 {
		t.Fatal("installed without asking")
	}
	// The choice survives a restart.
	if env.Updates = newUpdater(env, m, env.Updates.log); !env.Updates.state.Ask {
		t.Fatal("the choice was forgotten")
	}
	// An approval is for one maintenance window.
	choose(`{"approved":true}`)
	m.window(context.Background())
	m.window(context.Background())
	if len(h.restarted) != 1 {
		t.Fatalf("restarted %v, want once", h.restarted)
	}
	_, v := callUpdates(t, env, "GET", "/api/updates", "")
	if v.Approved || v.Last == nil || v.Last.Finished.IsZero() || len(v.Last.Steps) != 1 {
		t.Fatalf("after the window: %+v %+v", v, v.Last)
	}
	choose(`{"ask":false}`)
	m.window(context.Background())
	if len(h.restarted) != 2 {
		t.Fatal("not installed by itself")
	}
}

func TestUpdateNow(t *testing.T) {
	env, m := updatesEnv(t, t.TempDir(), &release.Client{}, "v2026.12.21")
	h := &updateHostFake{backupState: agentapi.BackupRunning, wait: make(chan struct{})}
	m.hosts = func() []namedHost { return []namedHost{{"router", true, h}} }
	now := func(want int) {
		t.Helper()
		if code, _ := callUpdates(t, env, "POST", "/api/updates/now", ""); code != want {
			t.Fatalf("update now: %d, want %d", code, want)
		}
	}
	now(http.StatusConflict) // a backup is running
	h.backupState = ""
	step := plan.Status{Title: "Router", State: plan.Running}
	env.Updates.setPlan(func() []plan.Status { return []plan.Status{step} })
	now(http.StatusConflict) // the plan is running a step
	step.State = plan.Done
	now(http.StatusAccepted)
	now(http.StatusConflict) // already running
	if code, _ := callUpdates(t, env, "POST", "/api/updates/look", ""); code != http.StatusConflict {
		t.Fatalf("look during an update: %d", code)
	}
	// The step is shown while it runs.
	waitUpdates(t, env, func(v updatesView) bool {
		return v.Last != nil && len(v.Last.Steps) == 1 && v.Last.Steps[0].State == stepRunning && v.Last.Steps[0].Text == "Restart chat" && v.Last.Progress == 0
	})
	close(h.wait)
	v := waitUpdates(t, env, func(v updatesView) bool { return !v.Running })
	if s := v.Last.Steps[0]; s.State != stepDone || s.Finished.Before(s.Started) || v.Last.Progress != 1 {
		t.Fatalf("the step: %+v", s)
	}
	if v.Last.By != "anna" || v.Last.Error != "" || len(h.restarted) != 1 {
		t.Fatalf("done: %+v %v", v.Last, h.restarted)
	}
}

// The conductor restarts last in an update; the next process sees how it went.
func TestUpdateResultAfterRestart(t *testing.T) {
	for _, tc := range []struct{ after, want string }{{"v2026.12.23", ""}, {"v2026.12.21", "It runs v2026.12.21"}} {
		c := fakeRelease(t, "v2026.12.23", nil)
		dir := t.TempDir()
		env, m := updatesEnv(t, dir, c, "v2026.12.21")
		env.Programs.check(context.Background())
		m.installSelf = func(context.Context, programupdate.Bundle) error { return nil }
		down := make(chan struct{})
		restart := m.restartSelf
		if restart != nil {
			t.Fatal("the test's maintenance should not restart by itself")
		}
		m.restartSelf = func() { close(down) }
		env.Updates = newUpdater(env, m, env.Updates.log)
		if code, _ := callUpdates(t, env, "POST", "/api/updates/now", ""); code != http.StatusAccepted {
			t.Fatalf("update now: %d", code)
		}
		<-down
		// Until the process is gone the update is still running.
		env.Programs.use.Lock()
		if _, v := callUpdates(t, env, "GET", "/api/updates", ""); !v.Running {
			t.Fatal("the update was reported as done before the restart")
		}
		env.Programs.use.Unlock()

		env, _ = updatesEnv(t, dir, c, tc.after)
		_, v := callUpdates(t, env, "GET", "/api/updates", "")
		if v.Running || v.Last == nil || v.Last.To != "v2026.12.23" || v.Last.Finished.IsZero() ||
			(tc.want == "") != (v.Last.Error == "") || !strings.Contains(v.Last.Error, tc.want) {
			t.Fatalf("started again with %s: %+v", tc.after, v.Last)
		}
		state := stepDone
		if tc.want != "" {
			state = stepFailed
		}
		if s := v.Last.Steps; len(s) != 2 || s[0].State != stepDone || s[1].Text != restartConductor || s[1].State != state {
			t.Fatalf("steps after a restart with %s: %+v", tc.after, s)
		}
	}
}

func TestLookBySchedule(t *testing.T) {
	c := fakeRelease(t, "v2026.12.23", nil)
	dir := t.TempDir()
	env, _ := updatesEnv(t, dir, c, "v2026.12.21")
	u := env.Updates
	_, v := callUpdates(t, env, "GET", "/api/updates", "")
	if v.Schedule != defaultSchedule || v.NextLook.After(time.Now()) {
		t.Fatalf("never looked, so it is due: %+v %s", v.Schedule, v.NextLook)
	}
	u.lookNow(context.Background())
	if next := u.nextLook(); !next.After(time.Now()) || next.After(time.Now().Add(25*time.Hour)) {
		t.Fatalf("every day: %s", next)
	}
	if code, _ := callUpdates(t, env, "PUT", "/api/updates/schedule", `{"every":"minute","at":"04:15"}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid schedule: %d", code)
	}
	if code, _ := callUpdates(t, env, "PUT", "/api/updates/schedule", `{"every":"3h","at":"10:30"}`); code != http.StatusNoContent {
		t.Fatalf("schedule: %d", code)
	}
	// It survives a restart of the conductor, and so does when it last looked.
	env, _ = updatesEnv(t, dir, c, "v2026.12.21")
	_, v = callUpdates(t, env, "GET", "/api/updates", "")
	if v.Schedule.Every != "3h" || v.Checked.IsZero() || !v.NextLook.After(time.Now()) || v.NextLook.After(time.Now().Add(3*time.Hour)) {
		t.Fatalf("after a restart: %+v", v)
	}
}

func TestChooseWhenToRestart(t *testing.T) {
	dir := t.TempDir()
	env, m := updatesEnv(t, dir, &release.Client{}, "v2026.12.21")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	if code, _ := callUpdates(t, env, "PUT", "/api/updates/restarts", `{"every":"never","at":"05:00"}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid: %d", code)
	}
	if code, _ := callUpdates(t, env, "PUT", "/api/updates/restarts", `{"every":"2weeks","at":"22:30","day":3}`); code != http.StatusNoContent {
		t.Fatalf("restarts: %d", code)
	}
	env, _ = updatesEnv(t, dir, &release.Client{}, "v2026.12.21")
	_, v := callUpdates(t, env, "GET", "/api/updates", "")
	next := v.Maintenance.Local()
	if v.Restarts.Every != "2weeks" || next.Weekday() != time.Wednesday || next.Format("15:04") != "22:30" ||
		next.After(time.Now().Add(8*24*time.Hour)) {
		t.Fatalf("after a restart: %+v %s", v.Restarts, next)
	}
}

func TestWindowWaitsForBackup(t *testing.T) {
	env, m := updatesEnv(t, t.TempDir(), &release.Client{}, "v2026.12.21")
	h := &updateHostFake{backupState: agentapi.BackupRunning}
	m.hosts = func() []namedHost { return []namedHost{{"router", true, h}} }
	m.backupWait = 20 * time.Millisecond
	env.Updates.state.Ask, env.Updates.state.Approved = true, true
	m.window(context.Background())
	if _, v := callUpdates(t, env, "GET", "/api/updates", ""); len(h.restarted) != 0 || !v.Approved || !strings.Contains(v.Last.Error, "backup") {
		t.Fatalf("restarted %v during a backup: %+v %+v", h.restarted, v, v.Last)
	}
	h.backupState = ""
	m.window(context.Background())
	if len(h.restarted) != 1 {
		t.Fatal("not restarted after the backup")
	}
}
