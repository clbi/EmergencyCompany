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
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.0/24"}, // nätadress
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1"},    // prefix saknas
		{WAN: "eth0", LAN: "eth1", LANAddress: "fd00::1/64"},   // bara IPv4
		{WAN: "eth0; drop", LAN: "eth1", LANAddress: "10.20.0.1/24"},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", OpenPorts: []Port{{Proto: "sctp", Port: 1}}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", Forwards: []Forward{{Proto: "tcp", Port: 80, To: "192.168.1.5:80"}}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ServiceAddresses: []string{"10.21.0.10"}},
		{WAN: "eth0", LAN: "eth1", LANAddress: "10.20.0.1/24", ServiceAddresses: []string{"10.20.0.1"}},
	}
	for _, c := range bad {
		if _, err := c.validate(); err == nil {
			t.Errorf("godtogs: %+v", c)
		}
	}
}

// TestRouterInNetns bygger ett litet nät med tre namnrymder:
//
//	cli (10.20.0.50) -- lan -- rtr -- wan (198.51.100.2) -- inet (198.51.100.1)
//
// och kör tjänsten i rtr. Kräver root och iproute2.
func TestRouterInNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kräver root")
	}
	for _, bin := range []string{"ip", "python3"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " saknas")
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
		for _, n := range []string{"cli", "rtr", "inet"} {
			_, _ = sh("ip netns del " + ns(n))
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, n := range []string{"cli", "rtr", "inet"} {
		must("ip netns add " + ns(n))
		must("ip -n " + ns(n) + " link set lo up")
	}
	must(fmt.Sprintf("ip link add wan netns %s type veth peer name up0 netns %s", ns("rtr"), ns("inet")))
	must(fmt.Sprintf("ip link add lan netns %s type veth peer name eth0 netns %s", ns("rtr"), ns("cli")))
	must("ip -n " + ns("rtr") + " addr add 198.51.100.2/24 dev wan && ip -n " + ns("rtr") + " link set wan up")
	must("ip -n " + ns("inet") + " addr add 198.51.100.1/24 dev up0 && ip -n " + ns("inet") + " link set up0 up")
	// Ett försök att nå LAN direkt från internet, som brandväggen ska stoppa.
	must("ip -n " + ns("inet") + " route add 10.20.0.0/24 via 198.51.100.2")
	must("ip -n " + ns("cli") + " addr add 10.20.0.50/24 dev eth0 && ip -n " + ns("cli") + " link set eth0 up")
	must("ip netns exec " + ns("rtr") + " sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'")

	// Servrar som svarar med klientens adress.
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
	serve("cli", 80)
	serve("rtr", 2222)
	serve("rtr", 8443)
	client := `import socket,sys
try:
  s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=1.5);print(s.recv(100).decode())
except Exception as e:
  print("FEL", e)`
	if err := os.WriteFile(filepath.Join(dir, "cli.py"), []byte(client), 0o644); err != nil {
		t.Fatal(err)
	}
	connect := func(from, host string, port int) string {
		out, _ := sh(fmt.Sprintf("ip netns exec %s python3 %s %s %d", ns(from), filepath.Join(dir, "cli.py"), host, port))
		return out
	}
	time.Sleep(300 * time.Millisecond)

	// Utan brandvägg når internet LAN direkt.
	must("ip -n " + ns("rtr") + " addr add 10.20.0.1/24 dev lan && ip -n " + ns("rtr") + " link set lan up")
	must("ip -n " + ns("cli") + " route add default via 10.20.0.1")
	if got := connect("inet", "10.20.0.50", 80); got != "198.51.100.1" {
		t.Fatalf("förutsättning: inet borde nå cli utan brandvägg, fick %q", got)
	}

	cfg := Config{WAN: "wan", LAN: "lan", LANAddress: "10.20.0.1/24",
		OpenPorts: []Port{{Proto: "tcp", Port: 8443}},
		Forwards:  []Forward{{Proto: "tcp", Port: 8080, To: "10.20.0.50:80"}}}
	r, err := cfg.validate()
	if err != nil {
		t.Fatal(err)
	}
	// Kör tjänstens steg i rtr via en hjälpprocess (netns gäller per tråd).
	must("ip -n " + ns("rtr") + " addr flush dev lan")
	runInNetns(t, ns("rtr"), r)
	if out, _ := sh("ip -n " + ns("rtr") + " -4 addr show lan"); !strings.Contains(out, "10.20.0.1/24") {
		t.Fatalf("LAN-adressen sattes inte: %s", out)
	}

	cases := []struct {
		from, host string
		port       int
		want       string
	}{
		{"cli", "198.51.100.1", 80, "198.51.100.2"},    // ut med NAT
		{"inet", "10.20.0.50", 80, "FEL"},              // in mot LAN stoppas
		{"inet", "198.51.100.2", 2222, "FEL"},          // ej öppnad port på routern
		{"inet", "198.51.100.2", 8443, "198.51.100.1"}, // öppnad port
		{"inet", "198.51.100.2", 8080, "198.51.100.1"}, // vidarebefordring till cli
		{"cli", "10.20.0.1", 2222, "10.20.0.50"},       // LAN når routern fritt
	}
	for _, c := range cases {
		got := connect(c.from, c.host, c.port)
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("%s -> %s:%d: fick %q, ville ha %q", c.from, c.host, c.port, got, c.want)
		}
	}

	// Att lägga reglerna igen ersätter dem i stället för att dubblera.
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
		runtime.LockOSThread() // tråden släpps aldrig, så den dör med gorutinen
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
