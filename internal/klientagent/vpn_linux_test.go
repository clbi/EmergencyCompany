//go:build linux

package klientagent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// All the way on Linux: the VPN service in one network namespace and the agent's
// tunnel (wireguard-go and ip) in another, with a TCP connection through
// the tunnel to the router's LAN address. Requires root, ip and /dev/net/tun.
func TestUnixTunnelEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("lacks /dev/net/tun")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("lacks ip")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	for _, ns := range []string{"ecka-s", "ecka-c"} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		ip("netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	ip("link", "add", "eck-s", "netns", "ecka-s", "type", "veth", "peer", "eck-c", "netns", "ecka-c")
	ip("-n", "ecka-s", "addr", "add", "192.168.232.1/24", "dev", "eck-s")
	ip("-n", "ecka-c", "addr", "add", "192.168.232.2/24", "dev", "eck-c")
	// The router's LAN, which the computer should reach through the tunnel.
	ip("-n", "ecka-s", "addr", "add", "10.21.0.1/32", "dev", "lo")
	for _, l := range [][2]string{{"ecka-s", "eck-s"}, {"ecka-c", "eck-c"}, {"ecka-s", "lo"}, {"ecka-c", "lo"}} {
		ip("-n", l[0], "link", "set", l[1], "up")
	}

	dir := t.TempDir()
	cfg := vpn.Config{Address: "10.98.0.1/22", Endpoint: "192.168.232.1:51820", Routes: []string{"10.21.0.0/24"},
		DNS: []string{"10.21.0.1"}, Userspace: true, Interface: "eckwg0"}
	addr, settings, _ := cfg.Settings()
	key, _ := vpn.LoadOrCreateKey(filepath.Join(dir, "server.key"))
	settings.ServerPublic = key.PublicKey()
	store, _ := vpn.OpenStore(filepath.Join(dir, "enheter.json"), addr)
	a := &Agent{Dir: filepath.Join(dir, "agent")}
	_ = os.MkdirAll(a.Dir, 0o700)
	ck, err := a.vpnKey()
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.PutComputer("abc123", "LAPTOP-1", ck.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	v := klientapi.VPN{Address: p.Address.String(), ServerPublicKey: key.PublicKey().String(), Endpoint: settings.Endpoint,
		Routes: []string{"10.98.0.0/22", "10.21.0.0/24"}, Office: []string{"10.21.0.0/24"}}
	cj, _ := json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(dir, "config.json"), cj, 0o600)
	vj, _ := json.Marshal(v)
	_ = os.WriteFile(filepath.Join(a.Dir, vpnFile), vj, 0o600)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	srv := exec.CommandContext(ctx, "ip", "netns", "exec", "ecka-s", os.Args[0], "-test.run=^$")
	srv.Env = append(os.Environ(), "EC_KA_HELPER=server", "EC_KA_DIR="+dir)
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	cl := exec.CommandContext(ctx, "ip", "netns", "exec", "ecka-c", os.Args[0], "-test.run=^$")
	cl.Env = append(os.Environ(), "EC_KA_HELPER=client", "EC_KA_DIR="+dir)
	out, err := cl.CombinedOutput()
	if err != nil {
		t.Fatalf("datorn: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "hello from the office") || !strings.Contains(string(out), "tunnel gone") {
		t.Fatalf("datorn:\n%s", out)
	}
	t.Logf("%s", out)
}

func TestMain(m *testing.M) {
	switch os.Getenv("EC_KA_HELPER") {
	case "server":
		kaServer(os.Getenv("EC_KA_DIR"))
	case "client":
		kaClient(os.Getenv("EC_KA_DIR"))
	default:
		os.Exit(m.Run())
	}
}

func kaServer(dir string) {
	var cfg vpn.Config
	b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	_ = json.Unmarshal(b, &cfg)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	tun, _, err := vpn.OpenTunnel(cfg, dir, log)
	if err != nil {
		log.Error("server", "error", err)
		os.Exit(1)
	}
	defer func() { _ = tun.Close() }()
	// The computer should reach the router's LAN, not just the tunnel's address.
	l, err := net.Listen("tcp", "10.21.0.1:7777")
	if err != nil {
		log.Error("listen", "error", err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "hello from the office")
		_ = c.Close()
	}
}

// kaClient is the agent: it reads vpn.json as after a restart, sees that
// it is outside the office and sets up the tunnel.
func kaClient(dir string) {
	fail := func(msg string, err error) {
		println(msg, err.Error())
		os.Exit(1)
	}
	tun := NewTunnel(&Unix{OS: klientapi.Linux})
	a := &Agent{Dir: filepath.Join(dir, "agent"), Tunnel: tun, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Addrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.232.2")} }}
	ctx := context.Background()
	a.vpnStep(ctx)
	if r := a.vpnReport(); r.State != klientapi.VPNUp {
		fail("tunneln", errorString(r.State+": "+r.Error))
	}
	var lastErr error
	for range 20 {
		c, err := net.DialTimeout("tcp", "10.21.0.1:7777", time.Second)
		if err == nil {
			b, _ := io.ReadAll(c)
			_ = c.Close()
			println("answer through the tunnel:", string(b))
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr != nil {
		out, _ := exec.Command("ip", "route").CombinedOutput()
		println(string(out))
		fail("connect through the tunnel", lastErr)
	}
	// At the office the tunnel is taken down and the interface disappears.
	a.Addrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.21.0.50")} }
	a.Probe = func(context.Context, string, string) error { return nil }
	a.vpnStep(ctx)
	if _, err := net.InterfaceByName(TunnelName); err == nil {
		fail("the tunnel remains", errorString("at the office"))
	}
	println("tunnel gone at the office:", a.vpnReport().State)
	os.Exit(0)
}

type errorString string

func (e errorString) Error() string { return string(e) }
