package main

import (
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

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
