package firewall

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netns"
)

func TestValidate(t *testing.T) {
	ok := Config{WAN: "enp1s0", LAN: "enp2s0", LANAddress: "10.20.0.1/24",
		OpenPorts: []Port{{Proto: "TCP", Port: 443}},
		Forwards:  []Forward{{Proto: "tcp", Port: 8080, To: "10.20.0.10:80"}, {Proto: "udp", Port: 51820, To: "10.20.0.11"}}}
	r, err := ok.validate()
	if err != nil {
		t.Fatal(err)
	}
	if r.lanAddr.Masked().String() != "10.20.0.0/24" || r.open[0].Proto != "tcp" ||
		r.forwards[0].to.String() != "10.20.0.10:80" || r.forwards[1].to.String() != "10.20.0.11:51820" || r.forwards[1].proto != 17 {
		t.Fatalf("%+v", r)
	}
	bad := []Config{
		{WAN: "eth0", LAN: "eth0", LANAddress: "10.20.0.1/24"},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.0/24"}, // network address
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1"},    // prefix missing
		{WAN: "eth0", LAN: "eth1", LANAddress: "fd00::1/64"},   // only IPv4
		{WAN: "eth0; drop", LAN: "eth1", LANAddress: "10.20.0.1/24"},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", OpenPorts: []Port{{Proto: "sctp", Port: 1}}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", Forwards: []Forward{{Proto: "tcp", Port: 80, To: "192.168.1.5:80"}}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ServiceAddresses: []string{"10.21.0.10"}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ServiceAddresses: []string{"10.20.0.1"}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ServiceAddresses: []string{"10.20.0.10"}, ReleaseAddresses: []string{"10.20.0.10"}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ReleaseAddresses: []string{"10.20.0.1"}},
	}
	for _, c := range bad {
		if _, err := c.validate(); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
}

// TestRouterInNetns builds a small network with three namespaces:
//
//	cli (10.20.0.50) -- lan -- rtr -- wan (198.51.100.2) -- inet (198.51.100.1)
//
// and runs the service in rtr. Requires root and iproute2.
func TestRouterInNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, bin := range []string{"ip", "python3"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " missing")
		}
	}
	sh := func(cmd string) (string, error) {
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(cmd string) {
		t.Helper()
		if out, err := sh(cmd); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	pfx := fmt.Sprintf("ecfw%d", os.Getpid()%10000)
	ns := func(n string) string { return pfx + n }
	cleanup := func() {
		for _, n := range []string{"cli", "rtr", "inet", "ctr"} {
			_, _ = sh("ip netns del " + ns(n))
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, n := range []string{"cli", "rtr", "inet", "ctr"} {
		must("ip netns add " + ns(n))
		must("ip -n " + ns(n) + " link set lo up")
	}
	must(fmt.Sprintf("ip link add wan netns %s type veth peer name up0 netns %s", ns("rtr"), ns("inet")))
	must(fmt.Sprintf("ip link add lan netns %s type veth peer name eth0 netns %s", ns("rtr"), ns("cli")))
	must("ip -n " + ns("rtr") + " addr add 198.51.100.2/24 dev wan && ip -n " + ns("rtr") + " link set wan up")
	must("ip -n " + ns("inet") + " addr add 198.51.100.1/24 dev up0 && ip -n " + ns("inet") + " link set up0 up")
	// An attempt to reach the LAN directly from the internet, which the firewall should stop.
	must("ip -n " + ns("inet") + " route add 10.20.0.0/24 via 198.51.100.2")
	must("ip -n " + ns("cli") + " addr add 10.20.0.50/24 dev eth0 && ip -n " + ns("cli") + " link set eth0 up")
	// A container on the router, with a network of its own.
	must(fmt.Sprintf("ip link add ctr0 netns %s type veth peer name eth0 netns %s", ns("rtr"), ns("ctr")))
	must("ip -n " + ns("rtr") + " addr add 10.89.0.1/24 dev ctr0 && ip -n " + ns("rtr") + " link set ctr0 up")
	must("ip -n " + ns("ctr") + " addr add 10.89.0.2/24 dev eth0 && ip -n " + ns("ctr") + " link set eth0 up && ip -n " + ns("ctr") + " route add default via 10.89.0.1")
	must("ip -n " + ns("inet") + " route add 10.89.0.0/24 via 198.51.100.2") // Podman does the NAT for its networks
	must("ip netns exec " + ns("rtr") + " sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'")

	// Servers that answer with the client's address.
	server := `import socket,sys
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",int(sys.argv[1])));s.listen()
while True:
  c,a=s.accept();c.sendall(a[0].encode());c.close()`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "srv.py"), []byte(server), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	serve := func(n string, port int) {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns(n), "python3", filepath.Join(dir, "srv.py"), fmt.Sprint(port))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	serve("inet", 80)
	serve("inet", 25)
	serve("cli", 80)
	serve("rtr", 2222)
	serve("rtr", 8443)
	client := `import socket,sys
try:
  s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=1.5);print(s.recv(100).decode())
except Exception as e:
  print("FAIL", e)`
	if err := os.WriteFile(filepath.Join(dir, "cli.py"), []byte(client), 0o644); err != nil {
		t.Fatal(err)
	}
	connect := func(from, host string, port int) string {
		out, _ := sh(fmt.Sprintf("ip netns exec %s python3 %s %s %d", ns(from), filepath.Join(dir, "cli.py"), host, port))
		return out
	}
	time.Sleep(300 * time.Millisecond)

	// Without a firewall the internet reaches the LAN directly.
	must("ip -n " + ns("rtr") + " addr add 10.20.0.1/24 dev lan && ip -n " + ns("rtr") + " link set lan up")
	must("ip -n " + ns("cli") + " route add default via 10.20.0.1")
	if got := connect("inet", "10.20.0.50", 80); got != "198.51.100.1" {
		t.Fatalf("precondition: inet should reach cli without a firewall, got %q", got)
	}

	cfg := Config{WAN: "wan", LAN: "lan", LANAddress: "10.20.0.1/24",
		OpenPorts: []Port{{Proto: "tcp", Port: 8443}}, ContainerOut: []Port{{Proto: "tcp", Port: 25}},
		Forwards: []Forward{{Proto: "tcp", Port: 8080, To: "10.20.0.50:80"}}}
	r, err := cfg.validate()
	if err != nil {
		t.Fatal(err)
	}
	// Run the service's steps in rtr via a helper process (netns applies per thread).
	must("ip -n " + ns("rtr") + " addr flush dev lan")
	runInNetns(t, ns("rtr"), r)
	if out, _ := sh("ip -n " + ns("rtr") + " -4 addr show lan"); !strings.Contains(out, "10.20.0.1/24") {
		t.Fatalf("the LAN address was not set: %s", out)
	}

	cases := []struct {
		from, host string
		port       int
		want       string
	}{
		{"cli", "198.51.100.1", 80, "198.51.100.2"},    // out with NAT
		{"inet", "10.20.0.50", 80, "FAIL"},             // in to the LAN is stopped
		{"inet", "198.51.100.2", 2222, "FAIL"},         // port not opened on the router
		{"inet", "198.51.100.2", 8443, "198.51.100.1"}, // opened port
		{"inet", "198.51.100.2", 8080, "198.51.100.1"}, // forward to cli
		{"cli", "10.20.0.1", 2222, "10.20.0.50"},       // the LAN reaches the router freely
		{"ctr", "198.51.100.1", 25, "10.89.0.2"},       // a container to a port it may use
		{"ctr", "198.51.100.1", 80, "FAIL"},            // and to another one
	}
	for _, c := range cases {
		got := connect(c.from, c.host, c.port)
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("%s -> %s:%d: fick %q, ville ha %q", c.from, c.host, c.port, got, c.want)
		}
	}

	// A container's port that is published towards the internet, as Podman does it.
	if _, err := exec.LookPath("nft"); err == nil {
		serve("ctr", 2525)
		time.Sleep(300 * time.Millisecond)
		must("ip netns exec " + ns("rtr") + ` nft 'table ip pod { chain pre { type nat hook prerouting priority dstnat; tcp dport 2525 dnat to 10.89.0.2:2525; ip daddr 10.20.0.1 tcp dport 2526 dnat to 10.89.0.2:2525; }; }'`)
		if got := connect("inet", "198.51.100.2", 2525); got != "198.51.100.1" {
			t.Errorf("a published port: %q", got)
		}
		// One on an address in the LAN is not reached from the internet side.
		if got := connect("inet", "10.20.0.1", 2526); !strings.HasPrefix(got, "FAIL") {
			t.Errorf("a port published in the LAN is reached from the internet: %q", got)
		}
		if got := connect("cli", "10.20.0.1", 2526); got != "10.20.0.50" {
			t.Errorf("a port published in the LAN: %q", got)
		}
	}

	// Adding the rules again replaces them instead of duplicating.
	runInNetns(t, ns("rtr"), r)
	out, _ := sh("ip netns exec " + ns("rtr") + " nft list ruleset 2>/dev/null | grep -c masquerade")
	if _, err := exec.LookPath("nft"); err == nil && out != "1" {
		t.Errorf("masquerade-regler: %s", out)
	}
}

func runInNetns(t *testing.T, name string, r rules) {
	t.Helper()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // the thread is never released, so it dies with the goroutine
		orig, err := netns.Get()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = orig.Close() }()
		target, err := netns.GetFromName(name)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = target.Close() }()
		if err := netns.Set(target); err != nil {
			done <- err
			return
		}
		if err := ensureLANAddress(r.lan, r.lanAddr); err != nil {
			done <- err
			return
		}
		done <- apply(r)
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
