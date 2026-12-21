package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/intake"
)

type fakeReceiver map[string][]byte

func (f fakeReceiver) List(context.Context) ([]intake.Package, error) {
	var out []intake.Package
	for n, d := range f {
		at, err := time.Parse("20060102", n[:8])
		if err != nil {
			return nil, err
		}
		out = append(out, intake.Package{Name: n, Size: int64(len(d)), Received: at})
	}
	return out, nil
}

func (f fakeReceiver) Get(_ context.Context, name string) ([]byte, error) {
	d, ok := f[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return d, nil
}

func newIntakeEnv(t *testing.T) *Env {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	reg, err := hosts.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	secs, err := openSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := openDocuments(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	st, err := openExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &Env{Hosts: reg, Secrets: secs, StateDir: dir, Documents: docs, Export: st}
}

// Turned on, the receiver runs on the router with one opening in the
// firewall. Turned off, both are gone.
func TestIntakeOnRouter(t *testing.T) {
	defer func(d time.Duration) { deployCheckInterval = d }(deployCheckInterval)
	deployCheckInterval = time.Millisecond
	env := newIntakeEnv(t)
	rt := &removingRuntime{recordingRuntime: recordingRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{}}}}
	hoststest.Pair(t, env.Hosts, "router", rt, func() agentapi.HostInfo {
		return agentapi.HostInfo{Hostname: "router", Interfaces: []agentapi.Interface{
			{Name: "lan0", Addresses: []string{"10.20.0.2/24"}}, {Name: "wan0", Addresses: []string{"203.0.113.7/24"}, DefaultRoute: true}}}
	})
	answers := map[string]string{conductor.QCompanyName: "Contoso", conductor.QDomain: "contoso.se", conductor.QSubnet: "10.20.0.0/24",
		conductor.QLAN: "lan0", conductor.QWAN: "wan0"}
	run := func() {
		t.Helper()
		e, err := plan.New(append([]plan.Step{{ID: "router", Run: env.router}}, intakeSteps(env)...), nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		e.Preset(answers)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		if err := e.Run(ctx); err != nil {
			t.Fatalf("%v: %+v", err, e.Snapshot())
		}
	}
	openPorts := func() []firewall.Port {
		var cfg firewall.Config
		if err := json.Unmarshal([]byte(rt.applied["brandvagg"].Files["config.json"]), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.OpenPorts
	}
	opening := firewall.Port{Proto: "tcp", Port: intakePort}

	// Installed and running from the start.
	run()
	if _, ok := rt.applied[intakeWorkload]; !ok || !slices.Contains(openPorts(), opening) {
		t.Fatal("the receiver is not running from the start")
	}
	pl := &fakePlan{answers: answers, done: map[string]bool{"router": true}}
	env.Plan = pl
	c := newCollected(env, slog.New(slog.DiscardHandler), &getGoing{})
	if got := env.publicAddress(t.Context()); got != "203.0.113.7" {
		t.Fatalf("suggested address %q", got)
	}
	if err := c.turn(true, "203.0.113.7:7446"); err == nil {
		t.Fatal("an address with a port was accepted")
	}
	if err := c.turn(true, "crisis.contoso.se"); err != nil || len(pl.reran) != 0 {
		t.Fatalf("%v, reran %v", err, pl.reran)
	}
	w := rt.applied[intakeWorkload]
	if !slices.Contains(openPorts(), opening) || !w.HostNetwork || !w.Data || w.Files["tls.key"] == "" || w.Files["admin-ca.crt"] != env.hostsCAPEM() {
		t.Fatalf("on: %v %+v", openPorts(), w)
	}
	st, err := c.state(t.Context())
	if err != nil || st.Waiting == "" {
		t.Fatalf("before the step is done: %+v %v", st, err)
	}
	code, err := intake.ParseCode(st.Code)
	if err != nil || code.Addr != "crisis.contoso.se:7446" {
		t.Fatalf("%+v %v", code, err)
	}
	if strings.Contains(w.Files["config.json"], code.Token) {
		t.Fatal("the receiver got the token itself, not only its hash")
	}
	// Another address is only another code.
	if err := c.turn(true, "203.0.113.7"); err != nil || len(pl.reran) != 0 {
		t.Fatalf("%v, reran %v", err, pl.reran)
	}
	st, _ = c.state(t.Context())
	if again, _ := intake.ParseCode(st.Code); again.Addr != "203.0.113.7:7446" || again.Fingerprint != code.Fingerprint || again.Token != code.Token {
		t.Fatalf("the new code: %+v", again)
	}

	if err := c.turn(false, ""); err != nil || !slices.Equal(pl.reran, []string{"router", "intake"}) {
		t.Fatalf("%v, reran %v", err, pl.reran)
	}
	run()
	if slices.Contains(openPorts(), opening) || !slices.Contains(rt.removed, intakeWorkload) {
		t.Fatalf("off: %v, removed %v", openPorts(), rt.removed)
	}
}

type removingRuntime struct {
	recordingRuntime
	removed []string
}

func (r *removingRuntime) Remove(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.w, name)
	r.removed = append(r.removed, name)
	return nil
}

// Packages from the stick and the receiver are listed together and loaded
// with only the passphrase.
func TestCollectedPackages(t *testing.T) {
	env := newIntakeEnv(t)
	env.Plan = &fakePlan{done: map[string]bool{"router": true, "intake": true}}
	k, err := export.NewSealKey("lösenfras med åäö")
	if err != nil {
		t.Fatal(err)
	}
	b := testBundle()
	doc, err := export.NewDocument(export.DocumentKinds[0].ID, "Plan", "plan.txt", []byte("call everyone"))
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []export.Document{doc}
	data, err := export.WriteSealed(b, k)
	if err != nil {
		t.Fatal(err)
	}
	stick := t.TempDir()
	onStick := "emergencycompany-export-20261201-020000.ecx"
	if err := os.WriteFile(filepath.Join(stick, onStick), data, 0o600); err != nil {
		t.Fatal(err)
	}
	received := "20261202T020000000-" + "emergencycompany-export-20261202-020000.ecx"
	env.Directory = &directory{fake: newFakeDirectory()}
	going, err := openGetGoing(env, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	c := newCollected(env, slog.New(slog.NewTextHandler(&logged, nil)), going)
	c.stick = func(_ context.Context, f func(string) (bool, error)) error { _, err := f(stick); return err }
	c.receiver = func() (receivedPackages, error) { return fakeReceiver{received: data}, nil }
	c.lookAtStick(t.Context())
	h := c.api(func() string { return "" }, nil)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Losenfras", url.PathEscape("lösenfras med åäö"))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	state := func(w *httptest.ResponseRecorder) (s intakeState) {
		t.Helper()
		if err := json.Unmarshal(w.Body.Bytes(), &s); w.Code != http.StatusOK || err != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return s
	}
	if s := state(do("PUT", "/api/intake", `{"on":false}`)); s.On || s.Code != "" || len(s.Packages) != 1 || s.Packages[0].Name != onStick {
		t.Fatalf("off: %+v", s)
	}
	s := state(do("PUT", "/api/intake", `{"on":true,"address":"203.0.113.7"}`))
	if !s.On || s.Code == "" || len(s.Packages) != 2 || s.Packages[0].From != "receiver" || s.Packages[1].From != "stick" {
		t.Fatalf("on: %+v", s)
	}
	for _, p := range s.Packages {
		if err := env.Export.set(nil); err != nil {
			t.Fatal(err)
		}
		if w := do("POST", "/api/intake/"+p.From+"/"+p.Name, ""); w.Code != http.StatusOK || env.Export.get() == nil {
			t.Fatalf("%s: %d %s", p.From, w.Code, w.Body)
		}
	}
	if len(env.Documents.list()) != 1 {
		t.Fatal("the documents did not come along")
	}
	for _, p := range []string{"stick/../../etc/passwd", "stick/other.ecx", "receiver/other.ecx", "nowhere/" + onStick} {
		if w := do("POST", "/api/intake/"+p, ""); w.Code < 300 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}

	// Load and start on an installation on standby: the user gets an account.
	pl := env.Plan.(*fakePlan)
	pl.done["dns"], pl.done["anvandare"] = true, false
	path := "/api/intake/receiver/" + received + "?start"
	if w := do("POST", path, ""); w.Code != http.StatusOK || !slices.Contains(pl.reran, "dns") {
		t.Fatalf("%d %s, reran %v", w.Code, w.Body, pl.reran)
	}
	if !going.once(t.Context()) || !state(do("GET", "/api/intake", "")).Going.Waiting {
		t.Fatal("did not wait for the directory")
	}
	// The conductor restarts before the directory is running, and again
	// before anyone has seen the passwords.
	reopen := func() {
		t.Helper()
		if going, err = openGetGoing(env, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
		c.going = going
		h = c.api(func() string { return "" }, nil)
	}
	reopen()
	pl.done["anvandare"] = true
	if going.once(t.Context()) {
		t.Fatalf("not done: %+v", going.get())
	}
	reopen()
	g := state(do("GET", "/api/intake", "")).Going
	if g == nil || g.Waiting || g.Error != "" || len(g.Accounts.Created) != 1 || g.Accounts.Created[0].UID != "anna" || g.Accounts.Created[0].Password == "" {
		t.Fatalf("%+v", g)
	}
	if w := do("POST", path, ""); w.Code != http.StatusConflict {
		t.Fatalf("the passwords would be lost: %d %s", w.Code, w.Body)
	}
	if w := do("DELETE", "/api/intake/passwords", ""); w.Code != http.StatusNoContent {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// Once more: nobody gets a new password.
	if w := do("POST", path, ""); w.Code != http.StatusOK || going.once(t.Context()) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if a := going.get().Accounts; len(a.Created) != 0 || a.Existing != 1 || len(a.Gone) != 0 {
		t.Fatalf("the second time: %+v", a)
	}

	// An alert when nothing has come for a few days.
	last := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	c.checkSilence(t.Context(), last.Add(intakeSilence-time.Hour))
	if strings.Contains(logged.String(), "no collected package") {
		t.Fatalf("alerted too early: %s", &logged)
	}
	c.checkSilence(t.Context(), last.Add(intakeSilence+time.Hour))
	if !strings.Contains(logged.String(), "no collected package has arrived") {
		t.Fatalf("no alert: %s", &logged)
	}
}
