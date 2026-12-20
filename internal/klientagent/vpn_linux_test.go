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

// Hela vägen på Linux: VPN-tjänsten i en nätverksnamnrymd och agentens
// tunnel (wireguard-go och ip) i en annan, med en TCP-anslutning genom
// tunneln till routerns LAN-adress. Kräver root, ip och /dev/net/tun.
func TestUnixTunnelEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kräver root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("saknar /dev/net/tun")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("saknar ip")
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
	// Routerns LAN, som datorn ska nå genom tunneln.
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
	if !strings.Contains(string(out), "hej från kontoret") || !strings.Contains(string(out), "tunneln borta") {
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
		log.Error("server", "fel", err)
		os.Exit(1)
	}
	defer func() { _ = tun.Close() }()
	// Datorn ska nå routerns LAN, inte bara tunnelns adress.
	l, err := net.Listen("tcp", "10.21.0.1:7777")
	if err != nil {
		log.Error("listen", "fel", err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "hej från kontoret")
		_ = c.Close()
	}
}

// kaClient är agenten: den läser vpn.json som efter en omstart, ser att
// den är utanför kontoret och sätter upp tunneln.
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
			println("svar genom tunneln:", string(b))
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr != nil {
		out, _ := exec.Command("ip", "route").CombinedOutput()
		println(string(out))
		fail("anslut genom tunneln", lastErr)
	}
	// På kontoret tas tunneln ner och gränssnittet försvinner.
	a.Addrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.21.0.50")} }
	a.Probe = func(context.Context, string, string) error { return nil }
	a.vpnStep(ctx)
	if _, err := net.InterfaceByName(TunnelName); err == nil {
		fail("tunneln finns kvar", errorString("på kontoret"))
	}
	println("tunneln borta på kontoret:", a.vpnReport().State)
	os.Exit(0)
}

type errorString string

func (e errorString) Error() string { return string(e) }
