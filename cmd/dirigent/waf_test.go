package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/appproxy"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/socd"
	"github.com/clbi/emergencycompany/internal/services/waf"
)

// wafEnv is appsEnv with certificates, as if the company's PKI had made them.
func wafEnv(t *testing.T) (*Env, *envStore, *moveHost, *moveHost) {
	t.Helper()
	env, ms, vard1, vard2 := appsEnv(t)
	names := []string{"waf", "soc", "dns", "socd", "waf.app.wiki", "waf.app.more", "appcert.more"}
	for _, n := range company.WAFServices {
		names = append(names, "waf.app."+n)
	}
	for _, n := range names {
		for _, ext := range []string{".crt", ".key"} {
			if _, err := env.Secrets.set(n+ext, n+ext); err != nil {
				t.Fatal(err)
			}
		}
	}
	return env, ms, vard1, vard2
}

func runWAFStep(t *testing.T, env *Env) plan.Status {
	t.Helper()
	e, err := plan.New([]plan.Step{{ID: wafStepID, Title: "WAF", Run: env.wafStep}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Preset(map[string]string{conductor.QCompanyName: "Contoso AB", conductor.QDomain: "contoso.se", conductor.QSubnet: "10.20.0.0/24", conductor.QWAN: "wan0", conductor.QLAN: "br0"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.Run(ctx)
	return e.Snapshot()[0]
}

func fileOf[T any](t *testing.T, h *moveHost, workload string) T {
	t.Helper()
	var v T
	w, ok := h.workload(workload)
	if !ok {
		t.Fatalf("%s does not run", workload)
	}
	if err := json.Unmarshal([]byte(w.Files["config.json"]), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// addressOf gives what the company's DNS answers for a name.
func addressOf(t *testing.T, h *moveHost, name string) string {
	t.Helper()
	for _, r := range fileOf[dns.Config](t, h, "dns").Zones[0].Records {
		if r.Name == name && r.Type == "A" {
			return r.Value
		}
	}
	return ""
}

func TestWAFStep(t *testing.T) {
	env, ms, vard1, vard2 := wafEnv(t)
	if _, err := env.Secrets.set("app.wiki-token", "s"); err != nil {
		t.Fatal(err)
	}
	commitFile(t, ms, appsFile+wikiApp)
	if st := runAppsStep(t, env); st.State != plan.Done {
		t.Fatalf("%+v", st)
	}

	answers := http.StatusOK
	cert, err := env.Hosts.CA().IssueKeyPair("id", pki.Server, []string{"id.contoso.se"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(answers) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	old := wafHTTPS
	wafHTTPS = func(string) string { return srv.Listener.Addr().String() }
	defer func() { wafHTTPS = old }()

	if st := runWAFStep(t, env); st.State != plan.Done || !strings.Contains(st.Message, "7 web services and apps") {
		t.Fatalf("%+v", st)
	}
	cfg := fileOf[waf.Config](t, vard1, wafWorkload)
	i := slices.IndexFunc(cfg.Apps, func(a waf.App) bool { return a.Name == "wiki" })
	if cfg.Address != "10.20.0.25" || len(cfg.Apps) != len(company.WAFServices)+1 || i < 0 || cfg.Apps[i].Secret == "" || cfg.Apps[i].Mode != company.WAFBlock {
		t.Fatalf("%+v", cfg)
	}
	w, _ := vard1.workload(wafWorkload)
	if w.Files["wiki.contoso.se.crt"] == "" || w.Files["id.contoso.se.key"] == "" || len(w.Files["token"]) < 33 {
		t.Fatalf("files: %v", w.Files)
	}
	if p := fileOf[appproxy.Config](t, vard1, appProxyWorkload); p.Apps[0].Secret != cfg.Apps[i].Secret {
		t.Fatal("the proxy lets anyone in")
	}
	if s, _ := vard1.workload("socd"); fileOf[socd.Config](t, vard1, "socd").WAF != "https://waf.contoso.se:9180" || s.Files["waf-token"] != w.Files["token"] || s.Hosts["waf.contoso.se"] != "10.20.0.25" {
		t.Fatalf("socd: %+v", s)
	}
	for name, want := range map[string]string{"id": "10.20.0.25", "chatt": "10.20.0.25", "wiki": "10.20.0.25", "waf": "10.20.0.25", "soc": "10.20.0.15"} {
		if got := addressOf(t, vard1, name); got != want {
			t.Errorf("%s is at %s, want %s", name, got, want)
		}
	}
	for _, h := range []*moveHost{vard1, vard2} {
		if !slices.Contains(h.guard.Addresses, "10.20.0.10") || slices.Contains(h.guard.Addresses, "10.20.0.15") || !slices.Contains(h.guard.From, "10.20.0.25") {
			t.Fatalf("guard: %+v", h.guard)
		}
	}
	// A conductor that has got a new address may pass by at once, before the steps run again.
	saved, addrs := env.Plan, env.LocalAddrs
	env.Plan = &fakePlan{answers: map[string]string{conductor.QCompanyName: "Contoso AB", conductor.QDomain: "contoso.se", conductor.QSubnet: "10.20.0.0/24"}}
	env.LocalAddrs = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.20.0.7/24")} }
	if err := env.networkChanged(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	env.Plan, env.LocalAddrs = saved, addrs
	if !slices.Contains(vard1.guard.From, "10.20.0.7") || !slices.Contains(vard2.guard.From, "10.20.0.7") {
		t.Fatalf("the guard stops the conductor on its new address: %+v", vard1.guard)
	}
	// The apps step keeps an app behind it, and a new one is added to it.
	commitFile(t, ms, appsFile+wikiApp+"  - {name: more, image: ghcr.io/a/b, port: 80}\n")
	_ = runAppsStep(t, env)
	if n := len(fileOf[waf.Config](t, vard1, wafWorkload).Apps); n != len(company.WAFServices)+2 {
		t.Fatalf("%d apps behind the firewall", n)
	}

	// Turned off: straight to the services again.
	commitFile(t, ms, appsFile+wikiApp+"waf: {mode: 'off'}\n")
	if st := runWAFStep(t, env); st.State != plan.Done || !strings.Contains(st.Message, "turned off") {
		t.Fatalf("%+v", st)
	}
	if _, ok := vard1.workload(wafWorkload); ok || len(vard1.guard.Addresses) != 0 || addressOf(t, vard1, "id") != "10.20.0.10" || addressOf(t, vard1, "wiki") != "127.0.0.1" ||
		fileOf[socd.Config](t, vard1, "socd").WAF != "" || fileOf[appproxy.Config](t, vard1, appProxyWorkload).Apps[0].Secret != "" {
		t.Fatal("something still goes through the firewall")
	}
}

// If the firewall does not pass requests on, people keep going straight to the services.
func TestWAFThatDoesNotWork(t *testing.T) {
	env, ms, vard1, _ := wafEnv(t)
	commitFile(t, ms, appsFile)
	old, wait := wafHTTPS, wafWait
	defer func() { wafHTTPS, wafWait = old, wait }()
	wafHTTPS, wafWait = func(string) string { return "127.0.0.1:1" }, 50*time.Millisecond
	if st := runWAFStep(t, env); st.State != plan.Failed || !strings.Contains(st.Error, "does not answer through") {
		t.Fatalf("%+v", st)
	}
	if env.wafActive() || len(vard1.guard.Addresses) != 0 {
		t.Fatal("the names go to a firewall that does not work")
	}
}

func TestWAFAPI(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := appsEnv(t)
	commitFile(t, ms, appsFile+"apps:\n  - {name: wiki, image: ghcr.io/a/b, port: 80}\n  - {name: mqtt, image: ghcr.io/a/c, port: 80, ports: [{port: 1883}]}\n")
	mux := http.NewServeMux()
	mux.Handle("/", env.appsAPI(func(*http.Request) string { return "anna" }))
	put := func(path, mode string) int {
		req := httptest.NewRequestWithContext(ctx, http.MethodPut, "/api/apps/waf"+path, strings.NewReader(`{"mode":"`+mode+`"}`))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code
	}
	for _, c := range []struct {
		path, mode string
		want       int
	}{{"", "detect", 200}, {"/wiki", "off", 200}, {"/wiki", "maybe", 422}, {"/nothere", "off", 422}, {"/chatt", "block", 200}, {"/chatt", "", 200}} {
		if got := put(c.path, c.mode); (got < 300) != (c.want < 300) || got >= 300 && got != c.want {
			t.Errorf("%s %s: %d, want %d", c.path, c.mode, got, c.want)
		}
	}
	v := env.wafView(env.desired(ctx), "contoso.se")
	modes := map[string]wafAppView{}
	for _, a := range v.Apps {
		modes[a.Name] = a
	}
	if v.Mode != "detect" || modes["wiki"].Mode != "off" || modes["chatt"].Choice != "" || modes["chatt"].Mode != "detect" || modes["mqtt"].Direct == "" {
		t.Fatalf("%+v", v)
	}
}
