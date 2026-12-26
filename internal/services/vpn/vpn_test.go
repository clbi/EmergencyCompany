package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

func newKey(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestStoreAllocation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "enheter.json")
	s, err := OpenStore(p, netip.MustParsePrefix("10.99.0.1/29"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := range 5 {
		peer, err := s.Add("anna", "enhet", newKey(t).PublicKey(), 0)
		if err != nil {
			t.Fatalf("enhet %d: %v", i, err)
		}
		got = append(got, peer.Address.String())
	}
	// .0 is the network, .1 the server and .7 broadcast.
	if strings.Join(got, " ") != "10.99.0.2 10.99.0.3 10.99.0.4 10.99.0.5 10.99.0.6" {
		t.Fatalf("adresser: %v", got)
	}
	if _, err := s.Add("anna", "one more", newKey(t).PublicKey(), 0); err != ErrNoAddress {
		t.Fatalf("full network: %v", err)
	}
	first := s.List("anna")[0]
	if err := s.Remove(first.ID, "bertil"); err == nil {
		t.Fatal("bertil could remove anna's device")
	}
	if err := s.Remove(first.ID, "anna"); err != nil {
		t.Fatal(err)
	}
	s2, _ := OpenStore(p, netip.MustParsePrefix("10.99.0.1/29"))
	if len(s2.List("")) != 4 || len(s2.PeerConfigs()) != 4 {
		t.Fatal("the devices were not saved")
	}
	if peer, _ := s2.Add("bertil", "mobil", newKey(t).PublicKey(), 0); peer.Address.String() != "10.99.0.2" {
		t.Fatalf("a free address was not reused: %v", peer.Address)
	}
	if _, err := s2.Add("anna", "x", newKey(t).PublicKey(), 4); err == nil || !strings.Contains(err.Error(), "4 devices") {
		t.Fatalf("max per user: %v", err)
	}
}

func TestClientConfig(t *testing.T) {
	server, client := newKey(t), newKey(t)
	cfg := Config{Address: "10.99.0.1/24", Endpoint: "vpn.exempel.se:51820", DNS: []string{"10.20.0.1"}, Routes: []string{"10.20.0.0/24"}}
	_, s, err := cfg.Settings()
	if err != nil {
		t.Fatal(err)
	}
	s.ServerPublic = server.PublicKey()
	out := ClientConfig(client, netip.MustParseAddr("10.99.0.2"), s)
	for _, want := range []string{
		"PrivateKey = " + client.String(), "Address = 10.99.0.2/32", "DNS = 10.20.0.1",
		"PublicKey = " + server.PublicKey().String(), "Endpoint = vpn.exempel.se:51820",
		"AllowedIPs = 10.99.0.0/24, 10.20.0.0/24", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, bad := range []Config{{Address: "x", Endpoint: "a:1"}, {Address: "10.99.0.1/24", Endpoint: "no-port"}, {Address: "10.99.0.1/24", Endpoint: "a:1", Routes: []string{"no"}}} {
		if _, _, err := bad.Settings(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if fileName("Annas mobil (jobb)") != "annas-mobil--jo" || fileName("!!!") != "vpn" {
		t.Errorf("filnamn: %q %q", fileName("Annas mobil (jobb)"), fileName("!!!"))
	}
}

func TestWebDevices(t *testing.T) {
	store, _ := OpenStore(filepath.Join(t.TempDir(), "enheter.json"), netip.MustParsePrefix("10.99.0.1/24"))
	applied := 0
	settings := ClientSettings{ServerPublic: newKey(t).PublicKey(), Endpoint: "vpn.exempel.se:51820", Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	h, auth := Handler(store, settings, func() error { applied++; return nil }, 2, nil, nil, nil)
	ts := httptest.NewServer(h)
	defer ts.Close()
	as := func(user string) func(method, path, body string, hdr ...string) (int, string) {
		ck := auth.StartSession(user)
		return func(method, path, body string, hdr ...string) (int, string) {
			req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
			req.Header.Set("Cookie", weblogin.CookieName("ec_vpn")+"="+ck)
			req.Header.Set("Content-Type", "application/json")
			for i := 0; i+1 < len(hdr); i += 2 {
				req.Header.Set(hdr[i], hdr[i+1])
			}
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			return r.StatusCode, string(b)
		}
	}
	anna, bertil := as("anna"), as("bertil")
	code, body := anna("POST", "/api/enheter", `{"name":"Annas mobil"}`)
	if code != 200 {
		t.Fatalf("skapa: %d %s", code, body)
	}
	var c created
	_ = json.Unmarshal([]byte(body), &c)
	if !strings.HasPrefix(c.QR, "data:image/png;base64,") || !strings.Contains(c.Config, "Address = 10.99.0.2/32") || c.Filename != "annas-mobil.conf" {
		t.Fatalf("svar: %+v", c)
	}
	if applied != 1 {
		t.Fatalf("the interface was updated %d times", applied)
	}
	if code, body := bertil("GET", "/api/enheter", ""); code != 200 || body != "[]\n" {
		t.Fatalf("bertil ser: %s", body)
	}
	if code, _ := bertil("DELETE", "/api/enheter/"+c.ID, "", "X-Requested-With", "vpn"); code != 404 {
		t.Fatalf("bertil tog bort annas enhet: %d", code)
	}
	if strings.Contains(mustRead(t, store), "PrivateKey") {
		t.Fatal("the client's private key was saved")
	}
	anna("POST", "/api/enheter", `{"name":"Dator"}`)
	if code, body := anna("POST", "/api/enheter", `{"name":"Tredje"}`); code != 409 {
		t.Fatalf("max two devices: %d %s", code, body)
	}
	if code, _ := anna("POST", "/api/enheter", `{"name":""}`); code != 400 {
		t.Fatalf("tomt namn: %d", code)
	}
	if code, _ := anna("DELETE", "/api/enheter/"+c.ID, "", "Sec-Fetch-Site", "cross-site", "X-Requested-With", "vpn"); code != 403 {
		t.Fatalf("call from another site: %d", code)
	}
	if code, _ := anna("DELETE", "/api/enheter/"+c.ID, "", "X-Requested-With", "vpn"); code != 204 {
		t.Fatalf("ta bort: %d", code)
	}
	r, _ := http.Get(ts.URL + "/api/enheter")
	if r.StatusCode != 401 {
		t.Fatalf("without sign-in: %d", r.StatusCode)
	}
}

func mustRead(t *testing.T, s *Store) string {
	b, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// All the way: the server in one network namespace, a client with the
// generated configuration in another, and a TCP connection through the tunnel. Requires
// root and /dev/net/tun; wireguard-go is used so the test does not depend on
// the kernel module.
func TestTunnelEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun")
	}
	run := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	_ = exec.Command("ip", "netns", "del", "ecvpn-s").Run()
	_ = exec.Command("ip", "netns", "del", "ecvpn-c").Run()
	run("netns", "add", "ecvpn-s")
	run("netns", "add", "ecvpn-c")
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", "ecvpn-s").Run()
		_ = exec.Command("ip", "netns", "del", "ecvpn-c").Run()
	})
	run("link", "add", "ecv-s", "netns", "ecvpn-s", "type", "veth", "peer", "ecv-c", "netns", "ecvpn-c")
	run("-n", "ecvpn-s", "addr", "add", "192.168.231.1/24", "dev", "ecv-s")
	run("-n", "ecvpn-c", "addr", "add", "192.168.231.2/24", "dev", "ecv-c")
	for _, ns := range [][2]string{{"ecvpn-s", "ecv-s"}, {"ecvpn-c", "ecv-c"}} {
		run("-n", ns[0], "link", "set", ns[1], "up")
		run("-n", ns[0], "link", "set", "lo", "up")
	}

	dir := t.TempDir()
	cfg := Config{Address: "10.99.0.1/24", Endpoint: "192.168.231.1:51820", Routes: []string{"10.20.0.0/24"}, Userspace: true, Interface: "ecwg0"}
	addr, settings, _ := cfg.Settings()
	store, _ := OpenStore(filepath.Join(dir, "enheter.json"), addr)
	client := newKey(t)
	peer, err := store.Add("anna", "test", client.PublicKey(), 0)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := LoadOrCreateKey(filepath.Join(dir, "server.key"))
	settings.ServerPublic = key.PublicKey()
	conf := filepath.Join(dir, "klient.conf")
	_ = os.WriteFile(conf, []byte(ClientConfig(client, peer.Address, settings)), 0o600)
	cj, _ := json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(dir, "config.json"), cj, 0o600)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	srv := exec.CommandContext(ctx, "ip", "netns", "exec", "ecvpn-s", os.Args[0], "-test.run=^$")
	srv.Env = append(os.Environ(), "EC_VPN_HELPER=server", "EC_VPN_DIR="+dir)
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	cl := exec.CommandContext(ctx, "ip", "netns", "exec", "ecvpn-c", os.Args[0], "-test.run=^$")
	cl.Env = append(os.Environ(), "EC_VPN_HELPER=client", "EC_VPN_DIR="+dir)
	out, err := cl.CombinedOutput()
	if err != nil {
		t.Fatalf("the client: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func TestMain(m *testing.M) {
	switch os.Getenv("EC_VPN_HELPER") {
	case "server":
		helperServer(os.Getenv("EC_VPN_DIR"))
	case "client":
		helperClient(os.Getenv("EC_VPN_DIR"))
	default:
		os.Exit(m.Run())
	}
}

func helperServer(dir string) {
	var cfg Config
	b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	_ = json.Unmarshal(b, &cfg)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	tun, _, err := OpenTunnel(cfg, dir, log)
	if err != nil {
		log.Error("server", "error", err)
		os.Exit(1)
	}
	defer func() { _ = tun.Close() }()
	l, err := net.Listen("tcp", "10.99.0.1:7777")
	if err != nil {
		log.Error("listen", "error", err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "hello from the VPN server")
		_ = c.Close()
	}
}

// helperClient reads the client's configuration as a WireGuard app would,
// sets up the tunnel and connects to the server through it.
func helperClient(dir string) {
	fail := func(msg string, err error) {
		println(msg, err.Error())
		os.Exit(1)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "klient.conf"))
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, " = "); ok {
			kv[k] = v
		}
	}
	priv, err := wgtypes.ParseKey(kv["PrivateKey"])
	if err != nil {
		fail("PrivateKey", err)
	}
	pub, err := wgtypes.ParseKey(kv["PublicKey"])
	if err != nil {
		fail("PublicKey", err)
	}
	ep, err := net.ResolveUDPAddr("udp", kv["Endpoint"])
	if err != nil {
		fail("Endpoint", err)
	}
	var allowed []netip.Prefix
	for _, a := range strings.Split(kv["AllowedIPs"], ", ") {
		allowed = append(allowed, netip.MustParsePrefix(a))
	}
	dev, err := OpenDevice("ecwgc", true, slog.Default())
	if err != nil {
		fail("device", err)
	}
	defer func() { _ = dev.Close() }()
	if err := dev.Configure(priv, 0, []PeerConfig{{PublicKey: pub, AllowedIPs: allowed, Endpoint: ep, Keepalive: 25}}); err != nil {
		fail("configure", err)
	}
	if err := SetAddress("ecwgc", netip.MustParsePrefix(kv["Address"])); err != nil {
		fail("address", err)
	}
	for _, a := range allowed {
		if out, err := exec.Command("ip", "route", "replace", a.String(), "dev", "ecwgc").CombinedOutput(); err != nil {
			fail("route "+string(out), err)
		}
	}
	var lastErr error
	for range 20 {
		c, err := net.DialTimeout("tcp", "10.99.0.1:7777", time.Second)
		if err == nil {
			b, _ := io.ReadAll(c)
			_ = c.Close()
			println("answer through the tunnel:", string(b))
			os.Exit(0)
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	if ud, ok := dev.(*userspaceDevice); ok {
		st, _ := ud.dev.IpcGet()
		println(st)
	}
	fail("connect through the tunnel", lastErr)
}

// The conductor lists and removes the users' own devices, but not the
// company's computers.
func TestComputerHandlerUserDevices(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "enheter.json"), netip.MustParsePrefix("10.99.0.1/24"))
	if err != nil {
		t.Fatal(err)
	}
	phone, err := s.Add("anna", "Annas telefon", newKey(t).PublicKey(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutComputer("ab12", "PC1", newKey(t).PublicKey()); err != nil {
		t.Fatal(err)
	}
	applied := 0
	srv := httptest.NewServer(ComputerHandler(s, ClientSettings{}, func() error { applied++; return nil }, 2, nil))
	t.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL + "/v1/enheter")
	if err != nil {
		t.Fatal(err)
	}
	var list []UserDevice
	_ = json.NewDecoder(resp.Body).Decode(&list)
	_ = resp.Body.Close()
	if len(list) != 1 || list[0].ID != phone.ID || list[0].User != "anna" || list[0].PublicKey != phone.PublicKey {
		t.Fatalf("devices = %+v", list)
	}
	del := func(id string) {
		req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/enheter/"+id, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE %s: %s", id, resp.Status)
		}
	}
	// The conductor adds a phone; the most devices per user still applies.
	add := func() (UserDeviceResponse, int) {
		b, _ := json.Marshal(UserDevice{User: "anna", Name: "iPhone", PublicKey: newKey(t).PublicKey().String()})
		resp, err := http.Post(srv.URL+"/v1/enheter", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out UserDeviceResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out, resp.StatusCode
	}
	added, code := add()
	if code != http.StatusOK || added.ID == "" || added.Address == "" || len(s.List("anna")) != 2 {
		t.Fatalf("added = %+v, %d", added, code)
	}
	if _, code := add(); code != http.StatusConflict {
		t.Fatalf("a third device: %d", code)
	}
	del(added.ID)
	applied = 0
	del("dator-ab12") // a computer is not removed this way
	del(phone.ID)
	del(phone.ID) // already gone
	if n := len(s.List("")); n != 1 || applied != 1 {
		t.Fatalf("left %d peers, applied %d times", n, applied)
	}
}
