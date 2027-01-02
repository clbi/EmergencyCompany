package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/pki"
)

// fakeNet is a machine's network settings without a machine.
type fakeNet struct {
	mu       sync.Mutex
	cur, old netconfig.Network
	pending  bool
	broken   bool // does not change when it is told to
}

func (f *fakeNet) Current() (netconfig.Network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur, nil
}
func (f *fakeNet) NICs() ([]netconfig.NIC, error) {
	return []netconfig.NIC{{Name: "enp1s0"}, {Name: "enp2s0"}, {Name: "enp3s0"}}, nil
}
func (f *fakeNet) Check(n netconfig.Network) error {
	if f.Pending() != nil {
		return netconfig.ErrPending
	}
	return n.ValidateChange()
}
func (f *fakeNet) Apply(_ context.Context, n netconfig.Network, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.broken {
		f.old, f.cur, f.pending = f.cur, n, true
	}
	return nil
}
func (f *fakeNet) Confirm() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pending {
		return netconfig.ErrNotPending
	}
	f.pending = false
	return nil
}
func (f *fakeNet) Revert(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pending {
		return netconfig.ErrNotPending
	}
	f.cur, f.pending = f.old, false
	return nil
}
func (f *fakeNet) Pending() *netconfig.Pending {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pending {
		return nil
	}
	return &netconfig.Pending{New: f.cur, Left: 100}
}

func lanNet(card, addr string) netconfig.Network {
	return netconfig.Network{Interface: card, Address: netip.MustParsePrefix(addr)}
}

type netFixture struct {
	t         *testing.T
	ns        *networkSettings
	plan      *fakePlan
	own, host *fakeNet
}

// newNetFixture is a conductor and the host vard1, on the same machine or on two.
func newNetFixture(t *testing.T, same bool) *netFixture {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &netFixture{t: t, own: &fakeNet{cur: lanNet("enp1s0", "10.20.0.3/24")}, host: &fakeNet{cur: lanNet("enp1s0", "10.20.0.2/24")},
		plan: &fakePlan{answers: map[string]string{conductor.QSubnet: "10.20.0.0/24", conductor.QWAN: "enp2s0 (192.168.1.40/24)", conductor.QLAN: "br0"},
			done: map[string]bool{"vard": true, "natverk": true, "router": true, "dns": true},
			used: map[string][]string{conductor.QSubnet: {"natverk", "router", "dns", "ldap"}, conductor.QWAN: {"router"}}}}
	env := &Env{Hosts: reg, StateDir: t.TempDir(), Plan: f.plan}
	if same {
		f.own = f.host
		env.SameMachine = &sameMachine{}
	}
	hoststest.Pair(t, reg, "vard1", nil, nil, hostagent.WithNetwork(f.host))
	if err := reg.SetAddr("vard1", "10.20.0.2"); err != nil {
		t.Fatal(err)
	}
	env.LocalAddrs = func() []netip.Prefix { n, _ := f.own.Current(); return []netip.Prefix{n.Address} }
	f.ns = newNetworkSettings(env, f.own, ":8080", slog.New(slog.DiscardHandler))
	f.ns.name, f.ns.delay, f.ns.wait = "vard1", time.Millisecond, 3*time.Second
	if !same {
		f.ns.name = "dirigent"
	}
	return f
}

func (f *netFixture) call(method, path string, body any) (int, networkSettingsView, string) {
	f.t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	f.ns.api().ServeHTTP(rec, httptest.NewRequest(method, "/api/network/settings"+path, strings.NewReader(string(b))))
	var v networkSettingsView
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	return rec.Code, v, rec.Body.String()
}

func (f *netFixture) view() networkSettingsView {
	_, v, _ := f.call("GET", "", nil)
	return v
}

func (f *netFixture) until(what string, ok func() bool) {
	f.t.Helper()
	for end := time.Now().Add(8 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			f.t.Fatalf("timeout: %s; %+v", what, f.view())
		}
	}
}

func (f *netFixture) hostAt() string {
	h, _ := f.ns.env.Hosts.Get("vard1")
	at, _, _ := net.SplitHostPort(h.APIAddr)
	return at
}

func TestNetworkSettingsSameMachine(t *testing.T) {
	f := newNetFixture(t, true)
	v := f.view()
	if len(v.Machines) != 1 || !v.Machines[0].Router || !v.Machines[0].Conductor || v.WAN != "enp2s0" || v.Subnet != "10.20.0.0/24" || len(v.Warnings) != 0 {
		t.Fatalf("%+v", v)
	}
	// The cards were swapped in the installation, and the address is to be in another network.
	code, _, body := f.call("POST", "", networkRequest{Machines: map[string]netconfig.Network{conductorID: lanNet("enp2s0", "10.30.0.2/24")}, WAN: "enp1s0", Subnet: "10.30.0.0/24"})
	if code != 200 {
		t.Fatal(code, body)
	}
	f.until("the machine changes", func() bool { v = f.view(); return v.Pending != nil && v.Pending.Seconds > 0 })
	if !v.Pending.Confirm || v.Pending.URL != "http://10.30.0.2:8080/network.html" {
		t.Fatalf("%+v", v.Pending)
	}
	if f.plan.answers[conductor.QSubnet] != "10.20.0.0/24" || len(f.plan.reran) != 0 {
		t.Fatal("the plan changed before the confirmation")
	}
	f.until("confirmed", func() bool { code, _, _ := f.call("POST", "/confirm", struct{}{}); return code == 200 })
	v = f.view()
	if v.Pending != nil || !v.ResultOK || v.Subnet != "10.30.0.0/24" || v.WAN != "enp1s0" || f.hostAt() != "10.30.0.2" {
		t.Fatalf("%+v, the host at %s", v, f.hostAt())
	}
	slices.Sort(f.plan.reran)
	if got := strings.Join(slices.Compact(f.plan.reran), " "); got != "dns ldap natverk router" {
		t.Fatalf("ran again: %s", got)
	}
	if got := f.ns.env.oldSubnets(); !slices.Equal(got, []string{"10.20.0.0/24"}) {
		t.Fatalf("left %v", got)
	}
}

func TestNetworkSettingsNotConfirmed(t *testing.T) {
	f := newNetFixture(t, true)
	change := networkRequest{Machines: map[string]netconfig.Network{conductorID: lanNet("enp1s0", "10.20.0.5/24")}}
	if code, _, body := f.call("POST", "", change); code != 200 {
		t.Fatal(body)
	}
	f.until("pending", func() bool { return f.own.Pending() != nil })
	if code, _, _ := f.call("POST", "", change); code != 400 {
		t.Fatal("a second change at the same time was accepted")
	}
	// The machine goes back by itself.
	_ = f.own.Revert(context.Background())
	f.until("noticed", func() bool { f.ns.follow(context.Background()); return f.view().Result != "" })
	if v := f.view(); v.ResultOK || v.Pending != nil || f.hostAt() != "10.20.0.2" || len(f.plan.reran) != 0 {
		t.Fatalf("%+v", v)
	}
	// And at once when the technician asks for it.
	_, _, _ = f.call("POST", "", change)
	f.until("undone", func() bool { code, _, _ := f.call("POST", "/revert", struct{}{}); return code == 200 })
	f.until("back", func() bool { n, _ := f.own.Current(); return n.Address.String() == "10.20.0.2/24" && f.view().ResultOK })
}

func TestNetworkSettingsRefuses(t *testing.T) {
	f := newNetFixture(t, false)
	one := func(id string, n netconfig.Network) networkRequest {
		return networkRequest{Machines: map[string]netconfig.Network{id: n}}
	}
	for name, c := range map[string]struct {
		req  networkRequest
		want string
	}{
		"nothing":          {networkRequest{}, "nothing is changed"},
		"the router's":     {one("vard1", lanNet("enp1s0", "10.20.0.1/24")), "which the router is to have"},
		"a service's":      {one("vard1", lanNet("enp1s0", "10.20.0.10/24")), "is to have"},
		"another network":  {one("vard1", lanNet("enp1s0", "10.30.0.2/24")), "not in 10.20.0.0/24"},
		"the same address": {one("vard1", lanNet("enp1s0", "10.20.0.3/24")), "cannot both have"},
		"the WAN card":     {one("vard1", lanNet("enp2s0", "10.20.0.2/24")), "both the company network and the internet"},
		"missing card":     {one("vard1", lanNet("enp9s0", "10.20.0.2/24")), "has no network card"},
		"DHCP on a host":   {one("vard1", netconfig.Network{DHCP: true}), "static address"},
		"only the network": {networkRequest{Subnet: "10.30.0.0/24"}, "not in 10.30.0.0/24"},
		"WAN on LAN":       {networkRequest{WAN: "enp1s0"}, "both the company network and the internet"},
		"unknown machine":  {one("vard9", lanNet("enp1s0", "10.20.0.2/24")), "no machine"},
	} {
		code, _, body := f.call("POST", "", c.req)
		if code != 400 || !strings.Contains(strings.ToLower(body), strings.ToLower(c.want)) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if f.own.Pending() != nil || f.host.Pending() != nil || f.view().Pending != nil {
		t.Fatal("something was changed")
	}
}

func TestNetworkSettingsHost(t *testing.T) {
	f := newNetFixture(t, false)
	if code, _, body := f.call("POST", "", networkRequest{Machines: map[string]netconfig.Network{"vard1": lanNet("enp3s0", "10.20.0.5/24")}}); code != 200 {
		t.Fatal(body)
	}
	// The conductor confirms the host by itself.
	f.until("done", func() bool { return f.view().ResultOK })
	if f.host.Pending() != nil || f.hostAt() != "10.20.0.5" || len(f.plan.reran) == 0 {
		t.Fatalf("host at %s, ran again %v", f.hostAt(), f.plan.reran)
	}

	// A host that is not reached on the new settings keeps its old address.
	f.host.broken, f.ns.wait = true, 200*time.Millisecond
	_, _, _ = f.call("POST", "", networkRequest{Machines: map[string]netconfig.Network{"vard1": lanNet("enp3s0", "10.20.0.6/24")}})
	f.until("failed", func() bool { v := f.view(); return v.Pending == nil && !v.ResultOK })
	if f.hostAt() != "10.20.0.5" {
		t.Fatalf("host at %s", f.hostAt())
	}
}

// Both machines move to another network in one change.
func TestNetworkSettingsBothMachines(t *testing.T) {
	f := newNetFixture(t, false)
	req := networkRequest{Subnet: "10.30.0.0/24", Machines: map[string]netconfig.Network{
		conductorID: lanNet("enp1s0", "10.30.0.3/24"), "vard1": lanNet("enp1s0", "10.30.0.2/24")}}
	if code, _, body := f.call("POST", "", req); code != 200 {
		t.Fatal(body)
	}
	f.until("confirmed", func() bool { code, _, _ := f.call("POST", "/confirm", struct{}{}); return code == 200 })
	if v := f.view(); v.Subnet != "10.30.0.0/24" || f.hostAt() != "10.30.0.2" || f.host.Pending() != nil || f.own.Pending() != nil {
		t.Fatalf("%+v", v)
	}
}

// A change on the machine's own screen reaches the plan too.
func TestNetworkSettingsFollow(t *testing.T) {
	f, ctx := newNetFixture(t, true), context.Background()
	f.ns.follow(ctx)
	if len(f.plan.reran) != 0 {
		t.Fatalf("ran again without a change: %v", f.plan.reran)
	}
	_ = f.own.Apply(ctx, lanNet("enp1s0", "10.20.0.7/24"), time.Minute)
	f.ns.follow(ctx)
	if f.hostAt() != "10.20.0.2" {
		t.Fatal("followed a change that is not confirmed")
	}
	_ = f.own.Confirm()
	f.ns.follow(ctx)
	if f.hostAt() != "10.20.0.7" || len(f.plan.reran) == 0 {
		t.Fatalf("host at %s, ran again %v", f.hostAt(), f.plan.reran)
	}
}

func TestSubnetFixedWithSambaAD(t *testing.T) {
	f := newNetFixture(t, true)
	sec, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.ns.env.Secrets = sec
	if _, err := sec.set(secretSambaActive, "1"); err != nil {
		t.Fatal(err)
	}
	code, _, body := f.call("POST", "", networkRequest{Subnet: "10.30.0.0/24", Machines: map[string]netconfig.Network{conductorID: lanNet("enp1s0", "10.30.0.2/24")}})
	if code != 400 || !strings.Contains(body, "Samba AD") {
		t.Fatal(code, body)
	}
}

// The directory's certificate is renewed when the router gets another address.
func TestInternalCertFollowsAddress(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sec, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Hosts: reg, Secrets: sec}
	get := func(names ...string) string {
		c, _, err := env.internalCert("ldap", names)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := get("ldap.x.se", "10.20.0.1")
	if get("ldap.x.se", "10.20.0.1") != a {
		t.Fatal("renewed without a reason")
	}
	if b := get("ldap.x.se", "10.30.0.1"); b == a || !certCovers(b, []string{"10.30.0.1"}) {
		t.Fatal("not renewed")
	}
}

// The page loses the conductor as soon as the address changes, so what it shows
// before that must say where to go.
func TestNetworkPendingShowsTheNewAddressAtOnce(t *testing.T) {
	f := newNetFixture(t, false)
	n := lanNet("enp1s0", "10.20.0.5/24")
	f.ns.change = &networkChange{Conductor: &n}
	p := f.view().Pending
	if p == nil || !p.Confirm || p.URL != "http://10.20.0.5:8080/network.html" || p.Seconds != int(confirmTime.Seconds()) {
		t.Fatalf("pending: %+v", p)
	}
}

func TestCertificateForAnotherAddress(t *testing.T) {
	ca, err := pki.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.IssueKeyPair("git", pki.Server, []string{"git.contoso.se", "10.21.0.22"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crt := string(pki.EncodeCert(c.Leaf))
	if lacksName(crt, []string{"git.contoso.se", "10.21.0.22"}) || !lacksName(crt, []string{"git.contoso.se", "10.20.0.22"}) {
		t.Fatal("a certificate for the old address is kept, or one for the right address is replaced")
	}
	if !lacksName(crt, []string{"code.contoso.se", "10.21.0.22"}) {
		t.Fatal("a certificate without the name is kept")
	}
}
