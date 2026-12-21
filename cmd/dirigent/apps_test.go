package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/services/appproxy"
)

func (h *moveHost) Restart(ctx context.Context, n string) (agentapi.WorkloadStatus, error) {
	return h.Get(ctx, n)
}

// Update makes moveHost a host that can also pull an image again.
func (h *moveHost) Update(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.w[n]; !ok {
		return agentapi.WorkloadStatus{}, runtime.ErrNotFound
	}
	h.updated = append(h.updated, n)
	return agentapi.WorkloadStatus{Name: n, State: agentapi.Running}, nil
}

const appsFile = `version: 2
company: {name: Contoso AB, domain: contoso.se}
network: {subnet: 10.20.0.0/24}
hosts: [{name: vard1}, {name: vard2}]
`

const wikiApp = "apps:\n  - {name: wiki, image: 'ghcr.io/contoso/wiki:1', port: 8080, data: /srv, owner: 1000, env: {LANG: sv}, secrets: {TOKEN: wiki-token}}\n"

// appsEnv is a conductor with two hosts, the company CA and an address where
// the apps' proxy answers, as for an app that is up.
func appsEnv(t *testing.T) (*Env, *envStore, *moveHost, *moveHost) {
	t.Helper()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vard1, vard2 := newMoveHost(), newMoveHost()
	startMoveHost(t, reg, "vard1", vard1)
	startMoveHost(t, reg, "vard2", vard2)
	env.Hosts = reg
	env.Secrets, _ = openSecrets(env.StateDir)
	for k, v := range map[string]string{"backup.losenord": "apa bil", "appcert.wiki.crt": "WC", "appcert.wiki.key": "WK",
		"socd.klient.vard1.crt": "C1", "socd.klient.vard1.key": "K1", "socd.klient.vard2.crt": "C2", "socd.klient.vard2.key": "K2"} {
		if _, err := env.Secrets.set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(env.StateDir, companyCAFile), pki.EncodeCert(reg.CA().Cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONFile(filepath.Join(env.StateDir, backupStoreFile), backupStoreConn{URL: "https://10.20.0.20:443", ServerName: "backup.contoso.se"}); err != nil {
		t.Fatal(err)
	}
	env.backups = newBackupRunner(env, nil)
	env.backups.poll = time.Millisecond

	cert, err := reg.CA().IssueKeyPair("wiki", pki.Server, []string{"wiki.contoso.se"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	check, port, wait := deployCheckInterval, appHTTPSPort, appHealthWait
	t.Cleanup(func() { deployCheckInterval, appHTTPSPort, appHealthWait = check, port, wait })
	deployCheckInterval, appHealthWait = time.Millisecond, 100*time.Millisecond
	_, appHTTPSPort, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return env, ms, vard1, vard2
}

func runAppsStep(t *testing.T, env *Env) plan.Status {
	t.Helper()
	e, err := plan.New([]plan.Step{{ID: appsStepID, Title: "Own apps", Run: env.appsStep}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Preset(map[string]string{conductor.QCompanyName: "Contoso AB", conductor.QDomain: "contoso.se", conductor.QSubnet: "10.20.0.0/24"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = e.Run(ctx)
	return e.Snapshot()[0]
}

func TestAppsStep(t *testing.T) {
	ctx := context.Background()
	env, ms, vard1, vard2 := appsEnv(t)

	// A secret without a value stops the app with the reason.
	commitFile(t, ms, appsFile+wikiApp)
	if st := runAppsStep(t, env); st.State != plan.Failed || !strings.Contains(st.Error, "wiki-token has no value") {
		t.Fatalf("without the secret: %+v", st)
	}
	if _, ok := vard1.workload("app-wiki"); ok {
		t.Fatal("the app was started without its secret")
	}

	if _, err := env.Secrets.set("app.wiki-token", "s3cret"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Secrets.set("registry.ghcr.io", `{"username":"bot","password":"pat"}`); err != nil {
		t.Fatal(err)
	}
	if st := runAppsStep(t, env); st.State != plan.Done || !strings.Contains(st.Message, "https://wiki.contoso.se") {
		t.Fatalf("%+v", st)
	}
	w, _ := vard1.workload("app-wiki")
	if w.Image != "ghcr.io/contoso/wiki:1" || w.Env["TOKEN"] != "s3cret" || w.Env["LANG"] != "sv" || !w.Data || w.DataPath != "/srv" || w.Owner != 1000 ||
		w.Network != appNetwork || w.Alias != "wiki" || w.HostNetwork || len(w.Ports) != 0 || w.Files["ca.crt"] == "" || w.Hosts["id.contoso.se"] != "10.20.0.10" {
		t.Fatalf("workload: %+v", w)
	}
	if w.RegistryAuth == nil || w.RegistryAuth.Registry != "ghcr.io" || w.RegistryAuth.Password != "pat" {
		t.Fatalf("sign-in: %+v", w.RegistryAuth)
	}
	p, ok := vard1.workload(appProxyWorkload)
	var cfg appproxy.Config
	if !ok || json.Unmarshal([]byte(p.Files["config.json"]), &cfg) != nil || p.Files["wiki.crt"] != "WC" || p.Files["wiki.key"] != "WK" ||
		len(cfg.Apps) != 1 || cfg.Apps[0] != (appproxy.App{Name: "wiki", Host: "wiki.contoso.se", Upstream: "wiki:8080"}) ||
		len(p.Ports) != 1 || p.Ports[0].Host != 443 || p.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("proxy: %+v", p)
	}
	recs, err := env.appRecords(ctx, &conductor.Site{RouterHost: "vard1"})
	if err != nil || len(recs) != 1 || recs[0].Name != "wiki" || recs[0].Value != "127.0.0.1" {
		t.Fatalf("DNS: %+v %v", recs, err)
	}
	if bp, _ := env.backupPlan(ctx, slog.New(slog.DiscardHandler)); !slices.Contains(bp["vard1"], "app-wiki") || slices.Contains(bp["vard1"], appProxyWorkload) {
		t.Fatalf("backup: %v", bp)
	}

	// To another host: backed up here, restored there, and the proxy follows.
	commitFile(t, ms, appsFile+strings.Replace(wikiApp, "port: 8080", "port: 8080, host: vard2", 1))
	if st := runAppsStep(t, env); st.State != plan.Done {
		t.Fatalf("move: %+v", st)
	}
	if _, ok := vard1.workload("app-wiki"); ok || len(vard1.backups) != 1 {
		t.Fatalf("still on vard1, backups %+v", vard1.backups)
	}
	if _, ok := vard2.workload("app-wiki"); !ok || len(vard2.restores) != 1 || vard2.restores[0].Workload != "app-wiki" {
		t.Fatalf("not restored on vard2: %+v", vard2.restores)
	}
	_, p1 := vard1.workload(appProxyWorkload)
	_, p2 := vard2.workload(appProxyWorkload)
	if p1 || !p2 {
		t.Fatalf("proxy on vard1 %v, on vard2 %v", p1, p2)
	}

	// Out of the file: removed, and the data deleted after 30 days.
	commitFile(t, ms, appsFile)
	if st := runAppsStep(t, env); st.State != plan.Done {
		t.Fatalf("removal: %+v", st)
	}
	_, a := vard2.workload("app-wiki")
	_, p2 = vard2.workload(appProxyWorkload)
	if a || p2 {
		t.Fatal("the app or its proxy still runs")
	}
	log := slog.New(slog.DiscardHandler)
	env.purgeMoved(ctx, log, time.Now().Add(29*24*time.Hour))
	if len(vard2.purged) != 0 {
		t.Fatal("the data was deleted before 30 days")
	}
	env.purgeMoved(ctx, log, time.Now().Add(31*24*time.Hour))
	if !slices.Contains(vard2.purged, "app-wiki") {
		t.Fatalf("purged: %v", vard2.purged)
	}
}

// Added again within 30 days, the app gets its data back and it is not deleted.
func TestAppRemovedAndAddedAgain(t *testing.T) {
	env, ms, vard1, _ := appsEnv(t)
	if _, err := env.Secrets.set("app.wiki-token", "s"); err != nil {
		t.Fatal(err)
	}
	for _, y := range []string{appsFile + wikiApp, appsFile, appsFile + wikiApp} {
		commitFile(t, ms, y)
		if st := runAppsStep(t, env); st.State != plan.Done {
			t.Fatalf("%+v", st)
		}
	}
	env.purgeMoved(context.Background(), slog.New(slog.DiscardHandler), time.Now().Add(31*24*time.Hour))
	if len(vard1.purged) != 0 {
		t.Fatalf("purged the data of a running app: %v", vard1.purged)
	}
}

// One app that cannot run does not stop the others, and the apps are left
// alone when the file cannot be read.
func TestAppsStepErrors(t *testing.T) {
	env, ms, vard1, _ := appsEnv(t)
	commitFile(t, ms, appsFile+"apps:\n  - {name: far, image: ghcr.io/a/b, host: vard9}\n  - {name: near, image: ghcr.io/a/b}\n")
	st := runAppsStep(t, env)
	if st.State != plan.Failed || !strings.Contains(st.Error, "vard9") || strings.Contains(st.Error, "near:") {
		t.Fatalf("%+v", st)
	}
	if _, ok := vard1.workload("app-near"); !ok {
		t.Fatal("the other app was not started")
	}
	commitFile(t, ms, "version: 1\nnot: [valid\n")
	if st := runAppsStep(t, env); st.State != plan.Failed {
		t.Fatalf("a damaged file: %+v", st)
	}
	if _, ok := vard1.workload("app-near"); !ok {
		t.Fatal("the app was removed because the file could not be read")
	}
}

func TestAppsAPI(t *testing.T) {
	ctx := context.Background()
	env, ms, vard1, _ := appsEnv(t)
	commitFile(t, ms, appsFile)
	srv := httptest.NewServer(env.appsAPI(func(*http.Request) string { return "anna" }))
	defer srv.Close()
	call := func(method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if c, b := call("PUT", "/api/apps/app/wiki", `{"image":"ghcr.io/contoso/wiki:1","port":8080,"secrets":{"TOKEN":"wiki-token"}}`); c != 204 {
		t.Fatalf("add: %d %s", c, b)
	}
	log, _ := ms.repo.Log(ctx, company.Branch, 1)
	if len(log) != 1 || log[0].Author != "anna" || !strings.Contains(log[0].Subject, "wiki") {
		t.Fatalf("commit: %+v", log)
	}
	// The conductor's own changes of the file keep the apps.
	if _, err := ms.Sync(ctx, conductorAuthor); err != nil {
		t.Fatal(err)
	}
	if f := env.desired(ctx); f == nil || len(f.Apps) != 1 {
		t.Fatalf("after sync: %+v", f)
	}
	for path, body := range map[string]string{
		"/api/apps/app/git":            `{"image":"ghcr.io/a/b"}`,
		"/api/apps/app/x":              `{"image":"nginx"}`,
		"/api/apps/secrets/x":          `{"value":""}`,
		"/api/apps/secrets/A%20B":      `{"value":"x"}`,
		"/api/apps/registries/ghcr":    `{"username":"a","password":"b"}`,
		"/api/apps/registries/ghcr.io": `{"username":"a"}`,
	} {
		if c, b := call("PUT", path, body); c != 422 {
			t.Errorf("%s: %d %s", path, c, b)
		}
	}
	if c, _ := call("PUT", "/api/apps/app/x", `{"image":"ghcr.io/a/b","privileged":true}`); c != 400 {
		t.Errorf("unknown field: %d", c)
	}

	_, b := call("GET", "/api/apps", "")
	if !strings.Contains(b, `"missing":["wiki-token"]`) || !strings.Contains(b, "https://wiki.contoso.se") || !strings.Contains(b, "not deployed") {
		t.Fatalf("view: %s", b)
	}
	if c, b := call("PUT", "/api/apps/secrets/wiki-token", `{"value":"verysecret"}`); c != 204 {
		t.Fatalf("secret: %d %s", c, b)
	}
	if c, b := call("PUT", "/api/apps/registries/ghcr.io", `{"username":"bot","password":"mypat"}`); c != 204 {
		t.Fatalf("sign-in: %d %s", c, b)
	}
	_, _ = vard1.Apply(ctx, agentapi.Workload{Name: "app-wiki"})
	_, b = call("GET", "/api/apps", "")
	if strings.Contains(b, "verysecret") || strings.Contains(b, "mypat") || strings.Contains(b, "losenord") || strings.Contains(b, "missing") ||
		!strings.Contains(b, `"state":"running"`) || !strings.Contains(b, `"registries":["ghcr.io"]`) || !strings.Contains(b, `"secrets":["wiki-token"]`) {
		t.Fatalf("view: %s", b)
	}
	if c, b := call("POST", "/api/apps/app/wiki/update", ""); c != 204 || !slices.Equal(vard1.updated, []string{"app-wiki"}) {
		t.Errorf("update: %d %s %v", c, b, vard1.updated)
	}
	if c, _ := call("POST", "/api/apps/app/other/update", ""); c != 404 {
		t.Errorf("update of an unknown app: %d", c)
	}
	if c, _ := call("DELETE", "/api/apps/app/other", ""); c != 404 {
		t.Errorf("removal of an unknown app: %d", c)
	}
	if c, b := call("DELETE", "/api/apps/app/wiki", ""); c != 204 {
		t.Errorf("removal: %d %s", c, b)
	}
	if f := env.desired(ctx); len(f.Apps) != 0 {
		t.Errorf("after removal: %+v", f.Apps)
	}
}

// A change of the apps reruns the apps and DNS, and nothing else.
func TestAppsReconcile(t *testing.T) {
	e, err := plan.New(Steps(&Env{}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := company.Parse([]byte(appsFile))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := company.Parse([]byte(appsFile + wikiApp))
	if err != nil {
		t.Fatal(err)
	}
	got := e.Affected(change(old, cur, company.Diff(old, cur)))
	slices.Sort(got)
	if !slices.Equal(got, []string{"apps", "dns"}) {
		t.Fatalf("affected: %v", got)
	}
}
