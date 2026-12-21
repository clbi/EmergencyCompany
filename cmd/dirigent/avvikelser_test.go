package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

// routerRuntime är routervärden: brandväggen lägger in sina regler när den
// startas om.
type routerRuntime struct {
	logRuntime
	mu    sync.Mutex
	rules string
}

const originalRules = "table inet ec_firewall {\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}"

func (r *routerRuntime) Restart(_ context.Context, name string) (agentapi.WorkloadStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name == "brandvagg" {
		r.rules = originalRules
	}
	return agentapi.WorkloadStatus{Name: name, State: agentapi.Running}, nil
}

func (r *routerRuntime) firewall(context.Context) (agentapi.Firewall, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return agentapi.Firewall{Tables: []agentapi.FirewallTable{
		{Family: "inet", Name: "ec_firewall", Rules: r.rules},
		{Family: "ip", Name: "ec_nat", Rules: "table ip ec_nat {\n}"},
		{Family: "inet", Name: "netavark", Rules: "ändras av podman"},
	}}, nil
}

func routerHostForTest(t *testing.T, reg *hosts.Registry, rt *routerRuntime) {
	t.Helper()
	cert, err := reg.CA().IssueKeyPair("router", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(vardagent.Handler(rt, func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: "router"} }, nil,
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

// En brandväggsregel som lagts till på routervärden syns som en avvikelse
// och larmas, och försvinner efter Rätta.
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
	ms.checks = []kontroll{{"brandväggen", ms.checkBrandvagg}, {"tjänsterna", ms.checkTjanster}}
	if _, err := ms.Sync(ctx, dirigentenForfattare); err != nil {
		t.Fatal(err)
	}

	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("avvikelser i en orörd miljö: %d", n)
	}
	// Någon lägger till en regel direkt på routervärden.
	rt.mu.Lock()
	rt.rules = strings.Replace(originalRules, "policy drop;", "policy drop;\n\t\ttcp dport 22 accept", 1)
	rt.mu.Unlock()
	ms.checkAvvikelser(ctx)
	a := ms.drift.lista["brandvaggen/router"]
	if a == nil || len(ms.drift.lista) != 1 {
		t.Fatalf("avvikelser = %v", ms.drift.lista)
	}
	if !strings.Contains(logs.String(), `msg=avvikelse kontroll=brandväggen id=brandvaggen/router`) {
		t.Errorf("larmades inte:\n%s", logs.String())
	}
	// Samma avvikelse larmas inte igen vid nästa kontroll.
	ms.checkAvvikelser(ctx)
	if strings.Count(logs.String(), "msg=avvikelse ") != 1 {
		t.Errorf("larmades två gånger:\n%s", logs.String())
	}
	if _, err := ms.taIn(ctx, "brandvaggen/router", dirigentenForfattare); err == nil {
		t.Error("brandväggens regler gick att ta in i repot")
	}
	if err := ms.ratta(ctx, "brandvaggen/router"); err != nil {
		t.Fatal(err)
	}
	ms.checkAvvikelser(ctx)
	if n := len(ms.drift.lista); n != 0 {
		t.Fatalf("avvikelsen finns kvar efter Rätta: %v", ms.drift.lista)
	}

	// En tjänst som inte kör är också en avvikelse.
	rt.logRuntime.mu.Lock()
	rt.w["dns"] = agentapi.WorkloadStatus{Name: "dns", Kind: agentapi.Container, State: agentapi.Stopped}
	rt.logRuntime.mu.Unlock()
	ms.checkAvvikelser(ctx)
	if ms.drift.lista["tjanst/router/dns"] == nil {
		t.Errorf("avvikelser = %v", ms.drift.lista)
	}
}

// En användare som lagts till i katalogen förbi dirigenten är en avvikelse
// som kan tas in i repot.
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
	ms.checks = []kontroll{{"katalogen", ms.checkKatalog}}
	ms.checkAvvikelser(ctx)
	if len(ms.drift.lista) != 0 {
		t.Fatalf("avvikelser = %v", ms.drift.lista)
	}
	// Någon lägger till bo direkt i katalogen.
	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg", DisplayName: "Bo Berg"})
	g := dir.groups["ekonomi"]
	g.Members = append(g.Members, "bo")
	dir.groups["ekonomi"] = g
	// Dirigentens egen synk tar inte in katalogen i tysthet.
	if c, _ := ms.SyncPlan(ctx); c != c1 {
		t.Fatal("synken tog in katalogen")
	}
	ms.checkAvvikelser(ctx)
	a := ms.drift.lista["katalogen/anvandare.bo"]
	if a == nil || !a.KanTaIn || !strings.Contains(a.Titel, "lägg till användaren bo i ekonomi") {
		t.Fatalf("avvikelser = %+v", ms.drift.lista)
	}
	c, err := ms.taIn(ctx, "katalogen/anvandare.bo", ms.author("anna@contoso.se"))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ms.repo.Load(ctx, c)
	if len(f.Anvandare) != 2 {
		t.Fatalf("filen = %+v", f.Anvandare)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c {
		t.Error("intagen commit räknas inte som avstämd")
	}
	ms.checkAvvikelser(ctx)
	if len(ms.drift.lista) != 0 {
		t.Fatalf("avvikelser kvar = %v", ms.drift.lista)
	}
	// Rätta kör om stegen för katalogen.
	_ = dir.DeleteUser(ctx, "anna")
	ms.checkAvvikelser(ctx)
	if err := ms.ratta(ctx, "katalogen/anvandare.anna"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(reran, ",") != "anvandare" {
		t.Errorf("körde om %v", reran)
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
		t.Fatalf("avvikelser = %v (fel %v)", ms.drift.lista, ms.drift.fel)
	}
	_ = ms.ratta(ctx, "dns/wiki A")
	if strings.Join(reran, ",") != "dns" {
		t.Errorf("körde om %v", reran)
	}
}
