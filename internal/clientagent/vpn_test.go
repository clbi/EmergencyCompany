package clientagent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeTunnel struct {
	up    bool
	cfg   clientapi.VPN
	ups   int
	downs int
	fail  error
}

func (f *fakeTunnel) Up(_ context.Context, _ wgtypes.Key, v clientapi.VPN) error {
	if f.fail != nil {
		return f.fail
	}
	f.up, f.cfg = true, v
	f.ups++
	return nil
}

func (f *fakeTunnel) Down(context.Context) error {
	if f.up {
		f.downs++
	}
	f.up = false
	return nil
}

func (f *fakeTunnel) Interface() string { return TunnelName }

var testVPN = clientapi.VPN{Address: "10.99.0.2", ServerPublicKey: "x", Endpoint: "vpn.exempel.se:51820",
	Routes: []string{"10.99.0.0/22", "10.20.0.0/24"}, DNS: []string{"10.20.0.1"}, Domain: "exempel.se",
	Office: []string{"10.20.0.0/24"}, Probe: "10.20.0.17:443", ProbeName: "clients.exempel.se"}

// The tunnel is up outside the office and down at the office, and an address in
// the office network is not enough if client management does not answer there.
func TestVPNFollowsNetwork(t *testing.T) {
	dir := t.TempDir()
	tun := &fakeTunnel{}
	now := time.Date(2026, 12, 20, 22, 0, 0, 0, time.UTC)
	addrs := []netip.Addr{netip.MustParseAddr("192.168.1.10")}
	probes, probeOK := 0, false
	a := &Agent{Dir: dir, Tunnel: tun, Now: func() time.Time { return now },
		Addrs: func() []netip.Addr { return addrs },
		Probe: func(_ context.Context, addr, name string) error {
			probes++
			if tun.up {
				t.Error("the query to the office went while the tunnel was up")
			}
			if addr != "10.20.0.17:443" || name != "clients.exempel.se" {
				t.Errorf("query to %s %s", addr, name)
			}
			if !probeOK {
				return errors.New("no answer")
			}
			return nil
		}}
	ctx := context.Background()
	state := func() string { return a.vpnReport().State }

	// Without a setting there is no tunnel, but a key.
	a.vpnStep(ctx)
	if r := a.vpnReport(); r.State != clientapi.VPNOff || r.PublicKey == "" || tun.up {
		t.Fatalf("without a setting: %+v", r)
	}
	pub := a.vpnReport().PublicKey

	// Hemma: tunneln kommer upp.
	a.setVPN(&testVPN)
	a.vpnStep(ctx)
	if !tun.up || state() != clientapi.VPNUp || probes != 0 || tun.cfg.Address != "10.99.0.2" {
		t.Fatalf("hemma: %+v %s %d", tun, state(), probes)
	}
	a.vpnStep(ctx)
	if tun.ups != 1 {
		t.Fatal("the tunnel was restarted without a change")
	}

	// Till kontoret, via Wi-Fi: tunneln tas ner.
	addrs, probeOK = []netip.Addr{netip.MustParseAddr("10.20.0.120")}, true
	a.vpnStep(ctx)
	if tun.up || state() != clientapi.VPNOffice || probes != 1 {
		t.Fatalf("kontoret: %+v %s %d", tun, state(), probes)
	}
	a.vpnStep(ctx)
	if probes != 1 {
		t.Fatal("asked again without the network changing")
	}

	// Hotel with the same network as the office: the tunnel is up, and the query is
	// repeated after a while.
	addrs, probeOK = []netip.Addr{netip.MustParseAddr("10.20.0.55")}, false
	a.vpnStep(ctx)
	if !tun.up || state() != clientapi.VPNUp || probes != 2 {
		t.Fatalf("hotellet: %+v %s %d", tun, state(), probes)
	}
	now = now.Add(vpnRecheck)
	a.vpnStep(ctx)
	if !tun.up || probes != 3 || tun.ups != 3 {
		t.Fatalf("new query at the hotel: %+v %d", tun, probes)
	}

	// New agent after a restart: the setting and the key remain, so
	// the tunnel comes up before the agent has checked in.
	tun2 := &fakeTunnel{}
	b := &Agent{Dir: dir, Tunnel: tun2, Addrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.10")} }}
	b.vpnStep(ctx)
	if !tun2.up || b.vpnReport().PublicKey != pub {
		t.Fatalf("after restart: %+v", tun2)
	}

	// Errors are shown in the report and retried.
	tun3 := &fakeTunnel{fail: errors.New("WireGuard for Windows is not installed yet")}
	c := &Agent{Dir: dir, Tunnel: tun3, Addrs: b.Addrs}
	c.vpnStep(ctx)
	if r := c.vpnReport(); r.State != clientapi.VPNError || !strings.Contains(r.Error, "WireGuard") {
		t.Fatalf("error: %+v", r)
	}
	tun3.fail = nil
	c.vpnStep(ctx)
	if r := c.vpnReport(); r.State != clientapi.VPNUp || r.Error != "" {
		t.Fatalf("after error: %+v", r)
	}

	// The VPN is removed: the tunnel is taken down and the setting deleted.
	a.setVPN(nil)
	a.vpnStep(ctx)
	if tun.up || state() != clientapi.VPNOff {
		t.Fatalf("borttaget: %+v %s", tun, state())
	}
	if _, err := os.Stat(filepath.Join(dir, vpnFile)); !os.IsNotExist(err) {
		t.Fatal("the setting remained")
	}
}

func TestTunnelCommands(t *testing.T) {
	ctx := context.Background()
	f := &fakeCmds{have: map[string]bool{"resolvectl": true}}
	u := &Unix{OS: clientapi.Linux, Root: t.TempDir(), Run: f.run, Has: f.has}
	if err := u.tunnelCommands(ctx, "ec-vpn", testVPN); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip address replace 10.99.0.2/32 dev ec-vpn",
		"ip link set ec-vpn up",
		"ip route replace 10.99.0.0/22 dev ec-vpn metric 50",
		"ip route replace 10.20.0.0/24 dev ec-vpn metric 50",
		"resolvectl dns ec-vpn 10.20.0.1",
		"resolvectl domain ec-vpn ~exempel.se",
	}
	if strings.Join(f.ran, "\n") != strings.Join(want, "\n") {
		t.Errorf("Linux:\n%s", strings.Join(f.ran, "\n"))
	}

	root := t.TempDir()
	f = &fakeCmds{fail: map[string]bool{"add -inet 10.20.0.0/24": true}}
	m := &Unix{OS: clientapi.Darwin, Root: root, Run: f.run, Has: f.has}
	if err := m.tunnelCommands(ctx, "utun4", testVPN); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"ifconfig utun4 inet 10.99.0.2 10.99.0.2 netmask 255.255.255.255 up",
		"route -q -n add -inet 10.99.0.0/22 -interface utun4",
		"route -q -n add -inet 10.20.0.0/24 -interface utun4",
		"route -q -n change -inet 10.20.0.0/24 -interface utun4",
	}
	if strings.Join(f.ran, "\n") != strings.Join(want, "\n") {
		t.Errorf("Mac:\n%s", strings.Join(f.ran, "\n"))
	}
	if got := read(t, root, "/etc/resolver/exempel.se"); !strings.HasPrefix(got, resolverMark) || !strings.Contains(got, "nameserver 10.20.0.1\n") {
		t.Errorf("resolver: %q", got)
	}
	m.tunnelCleanup(&testVPN)
	if _, err := os.Stat(filepath.Join(root, "/etc/resolver/exempel.se")); !os.IsNotExist(err) {
		t.Error("the resolver file was not removed")
	}
}

func TestWGQuickConfig(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	got := WGQuickConfig(k, testVPN)
	for _, want := range []string{"PrivateKey = " + k.String(), "Address = 10.99.0.2/32", "DNS = 10.20.0.1, exempel.se",
		"Endpoint = vpn.exempel.se:51820", "AllowedIPs = 10.99.0.0/22, 10.20.0.0/24", "PersistentKeepalive = 25"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}
