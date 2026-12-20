package main

import (
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestPlanAddresses(t *testing.T) {
	cases := []struct{ in, router, start, end string }{
		{"10.20.0.0/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"10.20.0.7/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"172.16.0.0/16", "172.16.0.1", "172.16.0.100", "172.16.0.249"},
		{"192.168.5.0/25", "192.168.5.1", "192.168.5.64", "192.168.5.126"},
		{"192.168.5.32/27", "192.168.5.33", "192.168.5.48", "192.168.5.62"},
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
	for _, bad := range []string{"", "10.20.0.0", "8.8.8.0/24", "10.0.0.0/8", "10.20.0.0/29", "fd00::/64"} {
		if _, err := planAddresses(bad); err == nil {
			t.Errorf("%q godtogs", bad)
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
	// Ingen standardväg: första övriga kortet blir WAN.
	ifs[1].DefaultRoute = false
	if lan, wan := guessPorts(ifs, "10.20.0.2"); lan != "br0" || wan != "enp2s0" {
		t.Fatalf("lan=%s wan=%s", lan, wan)
	}
	// Dirigenten når värden på ett okänt kort.
	if lan, wan := guessPorts(ifs, "10.9.9.9"); lan == wan || lan == "" || wan == "" {
		t.Fatalf("lan=%s wan=%s", lan, wan)
	}
}

func TestInterfaceLabelRoundTrip(t *testing.T) {
	l := interfaceLabel(agentapi.Interface{Name: "enp2s0", Addresses: []string{"192.168.1.40/24"}, DefaultRoute: true})
	if nameOf(l) != "enp2s0" {
		t.Fatalf("%q", l)
	}
}
