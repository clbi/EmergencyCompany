package hostnet

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNameserversAndRoute(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stub := write("stub", "nameserver 127.0.0.53\noptions edns0\n")
	real := write("real", "# from DHCP\nnameserver 192.0.2.53\nnameserver ::1\nnameserver 198.51.100.53\n")
	p := Paths{Resolve: []string{filepath.Join(dir, "missing"), stub, real}}
	if got := strings.Join(p.Nameservers(), ","); got != "192.0.2.53,198.51.100.53" {
		t.Fatalf("namnservrar: %s", got)
	}
	p.Route = write("route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"br0\t0014000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"+
		"enp2s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	if got := p.defaultRouteIface(); got != "enp2s0" {
		t.Fatalf("default route: %q", got)
	}
	if r := p.DefaultRoutes(); len(r) != 1 || r[0].Gateway.String() != "192.168.0.1" || r[0].Metric != 100 {
		t.Fatalf("default routes: %+v", r)
	}
	// The kernel uses the route with the lowest metric.
	p.Route = write("route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"enp2s0\t00000000\t0100A8C0\t0003\t0\t0\t1024\t00000000\t0\t0\t0\n"+
		"br0\t00000000\t00000000\t0001\t0\t0\t100\t00000000\t0\t0\t0\n")
	if r := p.DefaultRoutes(); len(r) != 2 || r[0].Iface != "br0" || r[0].Gateway.IsValid() {
		t.Fatalf("default routes: %+v", r)
	}
}

func TestNoCable(t *testing.T) {
	// A card that is off is not the same as one without a cable.
	if noCable(net.FlagUp|net.FlagRunning) || !noCable(net.FlagUp) || noCable(0) {
		t.Fatal("wrong link")
	}
}

func TestVirtual(t *testing.T) {
	for _, n := range []string{"podman0", "virbr0", "vnet3", "veth1a2b"} {
		if !virtual(n) {
			t.Errorf("%s borde vara virtuellt", n)
		}
	}
	for _, n := range []string{"br0", "enp1s0", "eth0", "wlp2s0"} {
		if virtual(n) {
			t.Errorf("%s should not be virtual", n)
		}
	}
}
