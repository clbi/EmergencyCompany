package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

// routerRuntime is the router host: the firewall puts in its rules when it
// is restarted.
type routerRuntime struct {
	logRuntime
	mu    sync.Mutex
	rules string
	// cards are the host's network cards; restarting the firewall calls
	// restartFW, which can put the addresses back.
	cards     []agentapi.Interface
	restartFW func(r *routerRuntime)
}

func (r *routerRuntime) info() agentapi.HostInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return agentapi.HostInfo{Hostname: "router", Interfaces: slices.Clone(r.cards)}
}

const originalRules = "table inet ec_firewall {\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}"

func (r *routerRuntime) Restart(_ context.Context, name string) (agentapi.WorkloadStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name == "brandvagg" {
		r.rules = originalRules
		if r.restartFW != nil {
			r.restartFW(r)
		}
	}
	return agentapi.WorkloadStatus{Name: name, State: agentapi.Running}, nil
}

func (r *routerRuntime) firewall(context.Context) (agentapi.Firewall, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return agentapi.Firewall{Tables: []agentapi.FirewallTable{
		{Family: "inet", Name: "ec_firewall", Rules: r.rules},
		{Family: "ip", Name: "ec_nat", Rules: "table ip ec_nat {\n}"},
		{Family: "inet", Name: "netavark", Rules: "changed by podman"},
	}}, nil
}

func routerHostForTest(t *testing.T, reg *hosts.Registry, rt *routerRuntime) {
	t.Helper()
	cert, err := reg.CA().IssueKeyPair("router", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(vardagent.Handler(rt, rt.info, nil,
		vardagent.WithFirewall(rt.firewall)))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add("router", host, p, "fp-router"); err != nil {
		t.Fatal(err)
	}
}

// A firewall rule added on the router host shows up as a deviation and
// raises an alert, and disappears after Fix.
func TestAvvikelseBrandvagg(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &routerRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{
		"brandvagg": {Name: "brandvagg", Kind: agentapi.Container, State: agentapi.Running}}}, rules: originalRules}
	routerHostForTest(t, reg, rt)
	env.Hosts = reg
	var logs bytes.Buffer
	ms.log = slog.New(slog.NewTextHandler(&logs, nil))
	ms.poll = time.Millisecond
	ms.checks = []kontroll{{"firewall", ms.checkBrandvagg}, {"services", ms.checkTjanster}}
	if _, err := ms.Sync(ctx, dirigentenForfattare); err != nil {
		t.Fatal(err)
	}

	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("deviations in an untouched environment: %d", n)
	}
	// Someone adds a rule directly on the router host.
	rt.mu.Lock()
	rt.rules = strings.Replace(originalRules, "policy drop;", "policy drop;\n\t\ttcp dport 22 accept", 1)
	rt.mu.Unlock()
	ms.checkAvvikelser(ctx)
	a := ms.drift.lista["brandvaggen/router"]
	if a == nil || len(ms.drift.lista) != 1 {
		t.Fatalf("avvikelser = %v", ms.drift.lista)
	}
	if !strings.Contains(logs.String(), `msg=deviation check=firewall id=brandvaggen/router`) {
		t.Errorf("no alert:\n%s", logs.String())
	}
	// The same deviation does not raise an alert again at the next check.
	ms.checkAvvikelser(ctx)
	if strings.Count(logs.String(), "msg=deviation ") != 1 {
		t.Errorf("alerted twice:\n%s", logs.String())
	}
	if _, err := ms.taIn(ctx, "brandvaggen/router", dirigentenForfattare); err == nil {
		t.Error("the firewall's rules could be taken into the repo")
	}
	if err := ms.ratta(ctx, "brandvaggen/router"); err != nil {
		t.Fatal(err)
	}
	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("the deviation remains after Fix: %v", ms.drift.lista)
	}

	// A service that is not running is also a deviation.
	rt.logRuntime.mu.Lock()
	rt.w["dns"] = agentapi.WorkloadStatus{Name: "dns", Kind: agentapi.Container, State: agentapi.Stopped}
	rt.logRuntime.mu.Unlock()
	ms.checkAvvikelser(ctx)
	if ms.drift.lista["tjanst/router/dns"] == nil {
		t.Errorf("avvikelser = %v", ms.drift.lista)
	}
}

// A user added to the directory past the conductor is a deviation that can
// be taken into the repo.
func TestAvvikelseKatalog(t *testing.T) {
	ctx := context.Background()
	env, ms, dir, _ := miljoEnv(t)
	_, _ = dir.PutGroup(ctx, ldap.Group{CN: "ekonomi", Members: []string{"anna"}})
	_, _ = dir.PutUser(ctx, ldap.User{UID: "anna", GivenName: "Anna", Surname: "A", DisplayName: "Anna A"})
	c1, err := ms.Sync(ctx, dirigentenForfattare)
	if err != nil {
		t.Fatal(err)
	}
	var reran []string
	env.Rerun = func(ids []string) error { reran = append(reran, ids...); return nil }
	ms.checks = []kontroll{{"directory", ms.checkKatalog}}
	ms.checkAvvikelser(ctx)
	if len(ms.drift.lista) != 0 {
		t.Fatalf("avvikelser = %v", ms.drift.lista)
	}
	// Someone adds bo directly to the directory.
	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg", DisplayName: "Bo Berg"})
	g := dir.groups["ekonomi"]
	g.Members = append(g.Members, "bo")
	dir.groups["ekonomi"] = g
	// The conductor's own sync does not take in the directory silently.
	if c, _ := ms.SyncPlan(ctx); c != c1 {
		t.Fatal("the sync took in the directory")
	}
	ms.checkAvvikelser(ctx)
	a := ms.drift.lista["katalogen/anvandare.bo"]
	if a == nil || !a.KanTaIn || !strings.Contains(a.Titel, "add the user bo to ekonomi") {
		t.Fatalf("avvikelser = %+v", ms.drift.lista)
	}
	c, err := ms.taIn(ctx, "katalogen/anvandare.bo", ms.author("anna@contoso.se"))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ms.repo.Load(ctx, c)
	if len(f.Anvandare) != 2 {
		t.Fatalf("the file = %+v", f.Anvandare)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c {
		t.Error("a taken-in commit does not count as reconciled")
	}
	ms.checkAvvikelser(ctx)
	if len(ms.drift.lista) != 0 {
		t.Fatalf("avvikelser kvar = %v", ms.drift.lista)
	}
	// Fix reruns the steps for the directory.
	_ = dir.DeleteUser(ctx, "anna")
	ms.checkAvvikelser(ctx)
	if err := ms.ratta(ctx, "katalogen/anvandare.anna"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(reran, ",") != "anvandare" {
		t.Errorf("reran %v", reran)
	}
}

func TestAvvikelseDNS(t *testing.T) {
	ctx := context.Background()
	env, ms, _, answers := miljoEnv(t)
	answers["natverk.subnat"] = "10.20.0.0/24"
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		r := new(mdns.Msg)
		r.SetReply(q)
		if q.Question[0].Name == "intranat.contoso.se." {
			rr, _ := mdns.NewRR("intranat.contoso.se. 300 IN A 10.20.0.50")
			r.Answer = append(r.Answer, rr)
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	ms.dnsServer = pc.LocalAddr().String()
	var reran []string
	env.Rerun = func(ids []string) error { reran = append(reran, ids...); return nil }
	ms.checks = []kontroll{{"dns", ms.checkDNS}}
	c1, _ := ms.Sync(ctx, dirigentenForfattare)
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}, {Namn: "wiki", Typ: "A", Varde: "10.20.0.51"}}
	b, _ := f.Marshal()
	if _, err := ms.repo.Commit(ctx, miljo.Gren, c1, b, dirigentenForfattare, "dns", time.Time{}); err != nil {
		t.Fatal(err)
	}
	ms.checkAvvikelser(ctx)
	if len(ms.drift.lista) != 1 || ms.drift.lista["dns/wiki A"] == nil {
		t.Fatalf("deviations = %v (error %v)", ms.drift.lista, ms.drift.fel)
	}
	_ = ms.ratta(ctx, "dns/wiki A")
	if strings.Join(reran, ",") != "dns" {
		t.Errorf("reran %v", reran)
	}
}

// An opening in foretaget.yaml that the firewall does not accept is a
// deviation, and Fix reruns the router step.
func TestAvvikelseBrandvaggOppning(t *testing.T) {
	env, ms, _, _ := miljoEnv(t)
	var reran []string
	env.Rerun = func(ids []string) error { reran = append(reran, ids...); return nil }
	f := &miljo.Foretaget{Brandvagg: miljo.Brandvagg{Oppna: []miljo.Port{{Proto: "udp", Port: 51820}, {Proto: "tcp", Port: 443}, {Proto: "tcp", Port: 25}}}}
	fw := agentapi.Firewall{Tables: []agentapi.FirewallTable{{Family: "inet", Name: "ec_firewall", Rules: "table inet ec_firewall {\n\tchain input {\n" +
		"\t\tiifname \"wan0\" meta l4proto udp udp dport 51820 accept\n" +
		"\t\tiifname \"wan0\" tcp dport 443 accept\n" +
		"\t\tiifname \"wan0\" tcp dport 2525 accept\n\t}\n}"}}}
	got := ms.missingOpenings("router", fw, f)
	if len(got) != 1 || got[0].ID != "brandvaggen/router/tcp-25" {
		t.Fatalf("deviations = %+v", got)
	}
	if err := got[0].ratta(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reran, []string{"router"}) {
		t.Errorf("reran = %v", reran)
	}
	if n := len(ms.missingOpenings("router", fw, nil)); n != 0 {
		t.Errorf("deviations without a file: %d", n)
	}
}

// The router host's LAN card must have the router's and the services'
// addresses from natverk.subnat; Fix restarts the firewall, which sets them.
func TestAvvikelseNatverk(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ap, err := conductor.PlanAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"10.20.0.1/24"}
	for _, n := range conductor.ServiceNames {
		all = append(all, netip.PrefixFrom(ap.Services[n], 24).String())
	}
	rt := &routerRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{}},
		cards:     []agentapi.Interface{{Name: "eth0", Up: true, Addresses: []string{"192.0.2.10/24"}}, {Name: "eth1", Up: true, Addresses: all}},
		restartFW: func(r *routerRuntime) { r.cards[1].Addresses, r.cards[1].Up = all, true }}
	routerHostForTest(t, reg, rt)
	env.Hosts = reg
	ms.checks = []kontroll{{"network", ms.checkNatverk}}
	commitFile(t, ms, "version: 1\nforetag: {namn: Contoso AB, doman: contoso.se}\nnatverk: {subnat: 10.20.0.0/24, lan: eth1 (52:54:00:00:00:01), wan: eth0}\n")

	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("deviations in an untouched network: %v", ms.drift.lista)
	}
	// Someone removes a service address and takes the card down.
	rt.mu.Lock()
	rt.cards[1].Addresses, rt.cards[1].Up = all[:3], false
	rt.mu.Unlock()
	ms.checkAvvikelser(ctx)
	a := ms.drift.lista["natverket/router"]
	if a == nil || !strings.Contains(a.Detalj, "is down") || !strings.Contains(a.Detalj, all[3]) || a.KanTaIn {
		t.Fatalf("deviations = %v", ms.drift.lista)
	}
	if err := ms.ratta(ctx, "natverket/router"); err != nil {
		t.Fatal(err)
	}
	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("the deviation remains after Fix: %v", ms.drift.lista)
	}
	// A missing WAN card is reported too.
	rt.mu.Lock()
	rt.cards = rt.cards[1:]
	rt.restartFW = nil
	rt.mu.Unlock()
	ms.checkAvvikelser(ctx)
	if a := ms.drift.lista["natverket/router"]; a == nil || !strings.Contains(a.Detalj, "WAN card eth0 is missing") {
		t.Fatalf("deviations = %v", ms.drift.lista)
	}
}
