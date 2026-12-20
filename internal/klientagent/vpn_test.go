package klientagent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeTunnel struct {
	up    bool
	cfg   klientapi.VPN
	ups   int
	downs int
	fail  error
}

func (f *fakeTunnel) Up(_ context.Context, _ wgtypes.Key, v klientapi.VPN) error {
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

var testVPN = klientapi.VPN{Address: "10.99.0.2", ServerPublicKey: "x", Endpoint: "vpn.exempel.se:51820",
	Routes: []string{"10.99.0.0/22", "10.20.0.0/24"}, DNS: []string{"10.20.0.1"}, Domain: "exempel.se",
	Office: []string{"10.20.0.0/24"}, Probe: "10.20.0.17:443", ProbeName: "klient.exempel.se"}

// Tunneln är uppe utanför kontoret och nere på kontoret, och en adress i
// kontorets nät räcker inte om klienthanteringen inte svarar där.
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
				t.Error("frågan till kontoret gick medan tunneln var uppe")
			}
			if addr != "10.20.0.17:443" || name != "klient.exempel.se" {
				t.Errorf("fråga till %s %s", addr, name)
			}
			if !probeOK {
				return errors.New("inget svar")
			}
			return nil
		}}
	ctx := context.Background()
	state := func() string { return a.vpnReport().State }

	// Utan inställning finns ingen tunnel, men en nyckel.
	a.vpnStep(ctx)
	if r := a.vpnReport(); r.State != klientapi.VPNOff || r.PublicKey == "" || tun.up {
		t.Fatalf("utan inställning: %+v", r)
	}
	pub := a.vpnReport().PublicKey

	// Hemma: tunneln kommer upp.
	a.setVPN(&testVPN)
	a.vpnStep(ctx)
	if !tun.up || state() != klientapi.VPNUp || probes != 0 || tun.cfg.Address != "10.99.0.2" {
		t.Fatalf("hemma: %+v %s %d", tun, state(), probes)
	}
	a.vpnStep(ctx)
	if tun.ups != 1 {
		t.Fatal("tunneln startades om utan ändring")
	}

	// Till kontoret, via Wi-Fi: tunneln tas ner.
	addrs, probeOK = []netip.Addr{netip.MustParseAddr("10.20.0.120")}, true
	a.vpnStep(ctx)
	if tun.up || state() != klientapi.VPNOffice || probes != 1 {
		t.Fatalf("kontoret: %+v %s %d", tun, state(), probes)
	}
	a.vpnStep(ctx)
	if probes != 1 {
		t.Fatal("frågade igen utan att nätet ändrats")
	}

	// Hotell med samma nät som kontoret: tunneln är uppe, och frågan görs
	// om efter en stund.
	addrs, probeOK = []netip.Addr{netip.MustParseAddr("10.20.0.55")}, false
	a.vpnStep(ctx)
	if !tun.up || state() != klientapi.VPNUp || probes != 2 {
		t.Fatalf("hotellet: %+v %s %d", tun, state(), probes)
	}
	now = now.Add(vpnRecheck)
	a.vpnStep(ctx)
	if !tun.up || probes != 3 || tun.ups != 3 {
		t.Fatalf("ny fråga på hotellet: %+v %d", tun, probes)
	}

	// Ny agent efter omstart: inställningen och nyckeln finns kvar, så
	// tunneln kommer upp innan agenten checkat in.
	tun2 := &fakeTunnel{}
	b := &Agent{Dir: dir, Tunnel: tun2, Addrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.10")} }}
	b.vpnStep(ctx)
	if !tun2.up || b.vpnReport().PublicKey != pub {
		t.Fatalf("efter omstart: %+v", tun2)
	}

	// Fel visas i rapporten och försöks igen.
	tun3 := &fakeTunnel{fail: errors.New("WireGuard för Windows är inte installerat ännu")}
	c := &Agent{Dir: dir, Tunnel: tun3, Addrs: b.Addrs}
	c.vpnStep(ctx)
	if r := c.vpnReport(); r.State != klientapi.VPNError || !strings.Contains(r.Error, "WireGuard") {
		t.Fatalf("fel: %+v", r)
	}
	tun3.fail = nil
	c.vpnStep(ctx)
	if r := c.vpnReport(); r.State != klientapi.VPNUp || r.Error != "" {
		t.Fatalf("efter fel: %+v", r)
	}

	// VPN:et tas bort: tunneln tas ner och inställningen raderas.
	a.setVPN(nil)
	a.vpnStep(ctx)
	if tun.up || state() != klientapi.VPNOff {
		t.Fatalf("borttaget: %+v %s", tun, state())
	}
	if _, err := os.Stat(filepath.Join(dir, vpnFile)); !os.IsNotExist(err) {
		t.Fatal("inställningen låg kvar")
	}
}

func TestTunnelCommands(t *testing.T) {
	ctx := context.Background()
	f := &fakeCmds{have: map[string]bool{"resolvectl": true}}
	u := &Unix{OS: klientapi.Linux, Root: t.TempDir(), Run: f.run, Has: f.has}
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
	m := &Unix{OS: klientapi.Darwin, Root: root, Run: f.run, Has: f.has}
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
		t.Error("resolverfilen togs inte bort")
	}
}

func TestWGQuickConfig(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	got := WGQuickConfig(k, testVPN)
	for _, want := range []string{"PrivateKey = " + k.String(), "Address = 10.99.0.2/32", "DNS = 10.20.0.1, exempel.se",
		"Endpoint = vpn.exempel.se:51820", "AllowedIPs = 10.99.0.0/22, 10.20.0.0/24", "PersistentKeepalive = 25"} {
		if !strings.Contains(got, want) {
			t.Errorf("saknar %q i\n%s", want, got)
		}
	}
}
