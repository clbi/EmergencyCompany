package main

import (
	"net/netip"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestPlanAddresses(t *testing.T) {
	cases := []struct{ in, router, start, end string }{
		{"10.20.0.0/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"10.20.0.7/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"172.16.0.0/16", "172.16.0.1", "172.16.0.100", "172.16.0.249"},
		{"192.168.5.0/25", "192.168.5.1", "192.168.5.64", "192.168.5.126"},
	}
	for _, c := range cases {
		p, err := planAddresses(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if p.Router.String() != c.router || p.RangeStart.String() != c.start || p.RangeEnd.String() != c.end {
			t.Errorf("%s: %+v", c.in, p)
		}
	}
	// In a /27 DHCP hands out the upper part, above the services' addresses.
	p, err := planAddresses("192.168.5.32/27")
	if err != nil {
		t.Fatal(err)
	}
	if p.RangeEnd.String() != "192.168.5.62" || p.RangeStart.Compare(netip.MustParseAddr("192.168.5.48")) < 0 {
		t.Errorf("/27: %+v", p)
	}
	for n, a := range p.Services {
		if a.Compare(p.RangeStart) >= 0 {
			t.Errorf("%s (%s) is in the DHCP range from %s", n, a, p.RangeStart)
		}
	}
	for _, bad := range []string{"", "10.20.0.0", "8.8.8.0/24", "10.0.0.0/8", "10.20.0.0/29", "fd00::/64"} {
		if _, err := planAddresses(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestGuessPorts(t *testing.T) {
	ifs := []agentapi.Interface{
		{Name: "br0", Addresses: []string{"10.20.0.2/24"}},
		{Name: "enp2s0", Addresses: []string{"192.168.1.40/24"}, DefaultRoute: true},
		{Name: "enp3s0"},
	}
	if lan, wan := guessPorts(ifs, "10.20.0.2"); lan != "br0" || wan != "enp2s0" {
		t.Fatalf("lan=%s wan=%s", lan, wan)
	}
	// No default route: the first other card becomes WAN.
	ifs[1].DefaultRoute = false
	if lan, wan := guessPorts(ifs, "10.20.0.2"); lan != "br0" || wan != "enp2s0" {
		t.Fatalf("lan=%s wan=%s", lan, wan)
	}
	// The conductor reaches the host on an unknown card.
	if lan, wan := guessPorts(ifs, "10.9.9.9"); lan == wan || lan == "" || wan == "" {
		t.Fatalf("lan=%s wan=%s", lan, wan)
	}
}

func TestHostPort(t *testing.T) {
	ifs := []agentapi.Interface{{Name: "br0", Addresses: []string{"10.20.0.2/24"}}, {Name: "enp2s0", Addresses: []string{"192.168.1.40/24"}}}
	if p := hostPort(ifs, "10.20.0.2"); p != "br0" {
		t.Fatalf("%q", p)
	}
	if p := hostPort(ifs, "10.9.9.9"); p != "" {
		t.Fatalf("%q", p)
	}
}

func TestInterfaceLabelRoundTrip(t *testing.T) {
	l := interfaceLabel(agentapi.Interface{Name: "enp2s0", Addresses: []string{"192.168.1.40/24"}, DefaultRoute: true})
	if nameOf(l) != "enp2s0" {
		t.Fatalf("%q", l)
	}
}
