package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/nettest"
	"github.com/clbi/emergencycompany/internal/pki"
)

// countLog counts the lines a server logs.
type countLog struct{ n *atomic.Int32 }

func (c countLog) Write(b []byte) (int, error) { c.n.Add(1); return len(b), nil }

func newCountLog(n *atomic.Int32) *log.Logger { return log.New(countLog{n}, "", 0) }

// mapNames is what the company's DNS answers. The hosts are on the loopback
// address in tests.
var mapNames = map[string]string{nettest.LookupName: "203.0.113.9", "dns.contoso.se": "10.20.0.1", "ntp.contoso.se": "10.20.0.1",
	"id.contoso.se": "10.20.0.10", "chatt.contoso.se": "10.20.0.11", "pki.contoso.se": "10.20.0.14", "ad.contoso.se": "10.20.0.17",
	"wiki.contoso.se": "127.0.0.1"}

// okProbe reaches everything, except the addresses in bad.
func okProbe(bad map[string]error) *mapProbe {
	return &mapProbe{
		lanProbe: &lanProbe{
			lookup: func(_ context.Context, server, name string) ([]netip.Addr, error) {
				if err := cmp.Or(bad[server+":53"], bad["name "+name]); err != nil {
					return nil, err
				}
				at, ok := mapNames[name]
				if !ok {
					return nil, nettest.ErrNoAddress
				}
				return []netip.Addr{netip.MustParseAddr(at)}, nil
			},
			dial:   func(_ context.Context, a string) error { return bad[a] },
			routes: func() []hostnet.Route { return []hostnet.Route{{Iface: "eth0"}} },
		},
		tls: func(_ context.Context, a string, _ *tls.Config) error { return bad[a] },
		ntp: func(_ context.Context, a string) error { return bad[a] },
		app: func(_ context.Context, _, _ string, a company.App) error { return bad[a.Name] },
		own: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.20.0.1")}, bad["own"]
		},
	}
}

func getMap(t *testing.T, env *Env, p *mapProbe) networkMap {
	t.Helper()
	rec := httptest.NewRecorder()
	env.networkMapAPI(p).ServeHTTP(rec, httptest.NewRequest("GET", "/api/network/map", nil))
	var v networkMap
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return v
}

func (h mapHost) service(name string) *mapService {
	for i := range h.Services {
		if h.Services[i].Name == name {
			return &h.Services[i]
		}
	}
	return nil
}

func TestNetworkMap(t *testing.T) {
	env, ms, _, answers := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.Hosts = reg
	env.Secrets, _ = openSecrets(env.StateDir)
	env.LocalAddrs = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.20.0.3/24")} }
	fp := env.Plan.(*fakePlan)
	fp.done = map[string]bool{}

	// Before the pairing there is only the conductor.
	v := getMap(t, env, okProbe(nil))
	if v.Router != nil || len(v.Hosts) != 0 || v.Internet.State != reachUnknown || v.Conductor.Addresses[0] != "10.20.0.3" {
		t.Fatalf("%+v", v)
	}

	answers[conductor.QSubnet] = "10.20.0.0/24"
	answers[conductor.QLAN], answers[conductor.QWAN] = "br0 (10.20.0.2/24)", "enp3s0 (203.0.113.7/24)"
	for _, s := range []string{"router", "dns", "ntp", "dhcp", "pki", "idp", "chatt", "sambaad", "apps"} {
		fp.done[s] = true
	}
	if err := os.WriteFile(filepath.Join(env.StateDir, companyCAFile), pki.EncodeCert(reg.CA().Cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := env.updatePlacements(func(p *placements) { p.Deployed["idp"], p.Deployed["mattermost"] = "vard2", "vard1" }); err != nil {
		t.Fatal(err)
	}
	commitFile(t, ms, appsFile+"apps:\n  - {name: wiki, image: 'ghcr.io/contoso/wiki:1', port: 8080}\n  - {name: wiki-db, image: 'docker.io/library/postgres:16'}\n")
	run := func(names ...string) map[string]agentapi.WorkloadStatus {
		m := map[string]agentapi.WorkloadStatus{}
		for _, n := range names {
			m[n] = agentapi.WorkloadStatus{Name: n, Kind: agentapi.Container, State: agentapi.Running}
		}
		return m
	}
	one := &logRuntime{w: run("brandvagg", "dns", "ntp", "dhcp", "pki", "mattermost", "mattermost-db", "app-wiki", "app-wiki-db", "appproxy", "pc-vm01")}
	two := &logRuntime{w: run("idp", "addresses")}
	br0 := agentapi.Interface{Name: "br0", Up: true, Addresses: []string{"10.20.0.2/24", "10.20.0.1/24", "10.20.0.14/24"}}
	wan := agentapi.Interface{Name: "enp3s0", Up: true, DefaultRoute: true, Addresses: []string{"203.0.113.7/24"}}
	hoststest.Pair(t, reg, "vard1", one, func() agentapi.HostInfo {
		return agentapi.HostInfo{Interfaces: []agentapi.Interface{br0, wan}}
	})
	hoststest.Pair(t, reg, "vard2", two, nil)

	v = getMap(t, env, okProbe(nil))
	if v.Internet.State != reachOK || v.Router.State != reachOK || v.Router.WAN != "203.0.113.7" || v.Router.LAN != "10.20.0.1" {
		t.Fatalf("internet %+v router %+v", v.Internet, v.Router)
	}
	h1, h2 := v.Hosts[0], v.Hosts[1]
	// The router's and the services' addresses are not shown as the card's own.
	if len(h1.Cards) != 2 || len(h1.Cards[0].Addresses) != 1 || h1.Cards[0].Use != "company network" || h1.Cards[1].Use != "internet" {
		t.Fatalf("cards %+v", h1.Cards)
	}
	for _, h := range v.Hosts {
		for _, s := range h.Services {
			if s.State != reachOK {
				t.Errorf("%s: %+v", s.Name, s.reach)
			}
		}
	}
	if s := h2.service("Sign-in service"); s == nil || s.Addr != "10.20.0.10" || s.DNS != "id.contoso.se" || s.URL != "https://id.contoso.se" {
		t.Fatalf("the sign-in service: %+v", s)
	}
	if h1.service("wiki") == nil || !h1.service("wiki").App || h1.service("wiki-db").Addr != "" || h1.service("pc-vm01") == nil {
		t.Fatalf("apps and computers: %+v", h1.Services)
	}
	// Not chosen, or only something the others need.
	for _, n := range []string{"Windows domain (Samba AD)", "Email", "brandvagg", "appproxy"} {
		if h1.service(n) != nil {
			t.Errorf("%s is shown", n)
		}
	}

	// Runs but does not answer, a certificate that is not accepted, a stopped
	// database and a service that is gone.
	delete(one.w, "ntp")
	one.w["mattermost-db"] = agentapi.WorkloadStatus{Name: "mattermost-db", State: agentapi.Stopped}
	v = getMap(t, env, okProbe(map[string]error{"10.20.0.1:53": errors.New("timeout"), "wiki": errors.New("refused"),
		"10.20.0.14:443": &tls.CertificateVerificationError{Err: errors.New("expired")}}))
	h1 = v.Hosts[0]
	for n, want := range map[string]struct {
		state reachState
		text  string
	}{
		"DNS": {reachFailed, "does not answer on 10.20.0.1 udp 53: timeout"}, "wiki": {reachFailed, "refused"},
		"Certificates (PKI)": {reachWarning, "expired"}, "Chat": {reachFailed, "mattermost-db is stopped"},
		"Time server (NTP)": {reachFailed, "is not on the host"}, "DHCP": {reachOK, "no way of trying"},
	} {
		if s := h1.service(n); s == nil || s.State != want.state || !strings.Contains(s.Detail, want.text) {
			t.Errorf("%s: %+v", n, s)
		}
	}

	// Everything answers on its address, but not by name.
	one.w["ntp"] = agentapi.WorkloadStatus{Name: "ntp", State: agentapi.Running}
	one.w["mattermost-db"] = agentapi.WorkloadStatus{Name: "mattermost-db", State: agentapi.Running}
	v = getMap(t, env, okProbe(map[string]error{"name chatt.contoso.se": nettest.ErrNoAddress, "name " + nettest.LookupName: errors.New("SERVFAIL"), "own": errors.New("no such host")}))
	if s := v.Hosts[0].service("Chat"); s.State != reachFailed || !strings.Contains(s.Detail, "chatt.contoso.se is not in the company's DNS") {
		t.Errorf("a name that is missing: %+v", s)
	}
	if s := v.Hosts[0].service("DNS"); s.State != reachWarning || !strings.Contains(s.Detail, "not names on the internet") {
		t.Errorf("DNS without the internet: %+v", s)
	}
	if v.Conductor.State != reachWarning || !strings.Contains(v.Conductor.Detail, "own screen") {
		t.Errorf("the conductor asks another DNS: %+v", v.Conductor)
	}
	// With the web application firewall the web services' names go to it.
	if err := env.setWAFActive(true); err != nil {
		t.Fatal(err)
	}
	v = getMap(t, env, okProbe(nil))
	if s := v.Hosts[0].service("Chat"); s.State != reachFailed || !strings.Contains(s.Detail, "and not 10.20.0.25") {
		t.Errorf("a name that goes past the firewall: %+v", s)
	}
	if s := v.Hosts[0].service("Certificates (PKI)"); s.State != reachOK {
		t.Errorf("a service that is not behind it: %+v", s)
	}
	if err := env.setWAFActive(false); err != nil {
		t.Fatal(err)
	}

	// The router: the address is gone, no cable, and the internet cable.
	br0.Addresses = br0.Addresses[:1]
	if v = getMap(t, env, okProbe(nil)); v.Router.State != reachFailed || !strings.Contains(v.Router.Detail, "10.20.0.1") {
		t.Fatalf("%+v", v.Router)
	}
	br0.NoCable, wan.NoCable = true, true
	if v = getMap(t, env, okProbe(nil)); !strings.Contains(v.Router.Detail, "no cable") || v.Internet.State != reachFailed {
		t.Fatalf("%+v %+v", v.Router, v.Internet)
	}

	// A host that does not answer: its services are tried anyway.
	if err := reg.AddInProcess("vard2", http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	v = getMap(t, env, okProbe(map[string]error{"10.20.0.10:443": errors.New("timeout")}))
	if s := v.Hosts[1].service("Sign-in service"); v.Hosts[1].State != reachFailed || s == nil || s.State != reachFailed || !strings.Contains(s.Detail, "neither does the host") {
		t.Fatalf("%+v %+v", v.Hosts[1].reach, s)
	}

	// A conductor outside the plan's network.
	env.LocalAddrs = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.3/24")} }
	if v = getMap(t, env, okProbe(nil)); !strings.Contains(v.Warning, "192.168.1.3") {
		t.Fatalf("warning %q", v.Warning)
	}
}

// The service sees a whole handshake and not a broken connection, which it
// would log each time the map is updated.
func TestProbeTLS(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := reg.CA().IssueKeyPair("id", pki.Server, []string{"id.contoso.se"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var logged atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = newCountLog(&logged)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 20 {
		if err := probeTLS(ctx, addr, &tls.Config{RootCAs: reg.CA().Pool(), ServerName: "id.contoso.se", MinVersion: tls.VersionTLS12}); err != nil {
			t.Fatal(err)
		}
	}
	if n := logged.Load(); n != 0 {
		t.Fatalf("the service logged %d errors", n)
	}
	err = probeTLS(ctx, addr, &tls.Config{RootCAs: reg.CA().Pool(), ServerName: "soc.contoso.se", MinVersion: tls.VersionTLS12})
	if r := answered(hostAnswer{}, mapService{}, err); r.State != reachWarning {
		t.Fatalf("another name in the certificate: %+v", r)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if probeTLS(ctx, l.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12}) == nil {
		t.Fatal("a closed port answered")
	}
}
