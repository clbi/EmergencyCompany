package waf

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

func TestLogFilter(t *testing.T) {
	var out bytes.Buffer
	f := &logFilter{out: &out}
	in := `{"msg":"request","app":"chatt","method":"POST","status":200}
{"msg":"request","app":"chatt","method":"GET","status":403}
{"msg":"request","app":"id","method":"POST","status":303}
{"msg":"request blocked","app":"wiki"}
not JSON
`
	for i := range len(in) { // in pieces, as from a pipe
		if n, err := f.Write([]byte(in[i : i+1])); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	want := strings.SplitAfterN(in, "\n", 2)[1]
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, c := range []Config{
		{Host: "waf.contoso.se"},
		{Address: "10.20.0.25"},
		{Address: "10.20.0.25", Host: "waf.contoso.se", Apps: []App{{Name: "id", Domain: "id.contoso.se", Upstream: "http://10.20.0.10"}}},
	} {
		if _, err := YAML(c, "/etc/ec", "/data"); err == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
}

// TestWithRealWAF runs the real WAF with the service's configuration in front
// of an app. Requires EC_WAF_BIN (make waf).
func TestWithRealWAF(t *testing.T) {
	bin := os.Getenv("EC_WAF_BIN")
	if bin == "" {
		t.Skip("EC_WAF_BIN is not set")
	}
	ca, err := pki.NewCA("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	conf, data := t.TempDir(), t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(conf, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pair := func(file, name string) tls.Certificate {
		c, err := ca.IssueKeyPair(name, pki.Server, []string{name}, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
		write(file+".crt", pki.EncodeCert(c.Leaf))
		write(file+".key", k)
		return c
	}
	const token = "a-token-for-socd-that-is-long-enough"
	write("ca.crt", pki.EncodeCert(ca.Cert))
	write("token", []byte(token+"\n"))
	pair("tls", "waf.contoso.se")

	// The app answers with what it was sent.
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello")
				_ = c.Close()
			}
			return
		}
		if r.URL.Path == "/api/events" { // an open stream, like the chat's
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: first\n\n")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "%s|%s|%s|%d", r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get(Header), n)
	}))
	up.TLS = &tls.Config{}
	domains := map[string]string{"id": "block", "chatt": "block", "git": "block", "cccp": "detect", "wiki": "off"}
	cfg := Config{Address: "127.0.0.1", Host: "waf.contoso.se", ACME: "https://127.0.0.1:1/acme/directory", Networks: []string{"10.20.0.0/24"}}
	for n, mode := range domains {
		up.TLS.Certificates = append(up.TLS.Certificates, pair(n+".contoso.se", n+".contoso.se"))
		a := App{Name: n, Domain: n + ".contoso.se", Mode: mode}
		switch n {
		case "id":
			a.FreeText, a.NoExamples = []string{"password", "json.password"}, true
		case "chatt":
			a.FreeText, a.MaxBodyMB, a.Uploads = []string{"json.text", "json.endpoint", "name"}, 1, []Upload{{Path: "/api/files", Types: []string{"application/octet-stream"}}}
		case "git":
			a.ExceptRules, a.Uploads = []int{920450, 930130}, []Upload{{Types: []string{"application/x-git-upload-pack-request"}}}
		case "wiki":
			a.Secret = "shared"
		}
		cfg.Apps = append(cfg.Apps, a)
	}
	up.StartTLS()
	defer up.Close()
	for i := range cfg.Apps {
		cfg.Apps[i].Upstream = up.URL
	}
	y, err := YAML(cfg, conf, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := linkCerts(cfg, conf, data); err != nil {
		t.Fatal(err)
	}
	// All ports are held until every one is chosen; otherwise the same port can
	// be handed out twice.
	var addrs [3]string
	var held []net.Listener
	for i := range addrs {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, l)
		addrs[i] = l.Addr().String()
	}
	for _, l := range held {
		_ = l.Close()
	}
	web, admin, plain := addrs[0], addrs[1], addrs[2]
	s := string(y)
	for old, addr := range map[string]string{"127.0.0.1:443\n": web, "127.0.0.1:80\n": plain, "127.0.0.1:9180\n": admin} {
		if strings.Count(s, old) != 1 {
			t.Fatalf("%q is not once in\n%s", old, s)
		}
		s = strings.Replace(s, old, addr+"\n", 1)
	}
	path := filepath.Join(data, "waf.yaml")
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := exec.Command(bin, "-config", path)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { // the log is only safe to read after Wait
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("%s\n%s", s, out.String())
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	at := func(addr string) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
		// Every name is at addr.
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Timeout: 30 * time.Second, Transport: tr}
	}
	users, socd := at(web), at(admin)
	send := func(hc *http.Client, method, u, ctype string, body io.Reader, header ...string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, u, body)
		if err != nil {
			t.Fatal(err)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		for i := 0; i < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", web)
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 100 {
			t.Fatal("the WAF did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Events reach the page when they happen, although the answer goes on.
	resp, err := users.Get("https://chatt.contoso.se/api/events")
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, len("data: first"))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "data: first" {
		t.Errorf("the open stream: %q %v", first, err)
	}
	_ = resp.Body.Close()

	const attack = "' OR 1=1 UNION SELECT password FROM users-- <script>alert(1)</script>"
	q := url.QueryEscape(attack)
	form := "application/x-www-form-urlencoded"
	js := `{"text":"' OR 1=1 UNION SELECT password FROM users-- <script>alert(1)</script>"}`
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte("0032want 0123456789012345678901234567890123456789\n"))
	_ = zw.Close()
	for _, c := range []struct {
		what, method, url, ctype string
		body                     io.Reader
		header                   []string
		want                     int
	}{
		{"an ordinary page", "GET", "https://id.contoso.se/", "", nil, nil, 200},
		{"an attack in the address", "GET", "https://id.contoso.se/?q=" + q, "", nil, nil, 403},
		{"an attack in the user name", "POST", "https://id.contoso.se/login", form, strings.NewReader("username=" + q + "&password=x"), nil, 403},
		{"a password that looks like one", "POST", "https://id.contoso.se/login", form, strings.NewReader("username=anna&password=" + q), nil, 200},
		{"a chat message about SQL", "POST", "https://chatt.contoso.se/api/channels/1/messages", "application/json", strings.NewReader(js), nil, 200},
		{"the same in another field", "POST", "https://chatt.contoso.se/api/channels/1/messages", "application/json", strings.NewReader(strings.Replace(js, "text", "replyTo", 1)), nil, 403},
		{"a phone that turns on notifications", "PUT", "https://chatt.contoso.se/api/push", "application/json", strings.NewReader(`{"endpoint":"https://fcm.googleapis.com/fcm/send/dGVzdA:APA91bExample_-x","keys":{"p256dh":"BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM","auth":"tBHItJI5svbpez7KI4CCXg"}}`), nil, 200},
		{"a reaction", "PUT", "https://chatt.contoso.se/api/messages/1/reactions", "application/json", strings.NewReader(`{"emoji":"👍🏽","on":true}`), nil, 200},
		{"something large that is not a file", "POST", "https://chatt.contoso.se/api/files", "multipart/form-data; boundary=x",
			io.MultiReader(strings.NewReader("--x\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a.bin\"\r\n\r\n"), bytes.NewReader(make([]byte, 30<<20)), strings.NewReader("\r\n--x--\r\n")), nil, 413},
		{"a file with a name and content that look like an attack", "POST", "https://chatt.contoso.se/api/files?channel=1&name=" + q, "application/octet-stream", io.MultiReader(strings.NewReader(attack), bytes.NewReader(make([]byte, 100<<20))), nil, 200},
		{"an attack next to the name", "POST", "https://chatt.contoso.se/api/files?channel=" + q, "application/octet-stream", strings.NewReader("x"), nil, 403},
		{"git with packed requests", "POST", "https://git.contoso.se/org/repo.git/git-upload-pack", "application/x-git-upload-pack-request", &packed, []string{"Content-Encoding", "gzip"}, 200},
		{"a push larger than the limit", "POST", "https://git.contoso.se/org/repo.git/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(make([]byte, 30<<20)), nil, 200},
		{"an attack against git's pages", "GET", "https://git.contoso.se/?q=" + q, "", nil, nil, 403},
		{"detect", "GET", "https://cccp.contoso.se/?q=" + q, "", nil, nil, 200},
		{"off", "GET", "https://wiki.contoso.se/?q=" + q, "", nil, nil, 200},
	} {
		if code, body := send(users, c.method, c.url, c.ctype, c.body, c.header...); code != c.want {
			t.Errorf("%s: %d, want %d: %.200s", c.what, code, c.want, body)
		}
	}
	// What the client says about itself is dropped, and only the app proxy gets the secret.
	if _, body := send(users, "GET", "https://wiki.contoso.se/", "", nil, "X-Forwarded-For", "6.6.6.6", Header, "guess"); body != "wiki.contoso.se|127.0.0.1|shared|0" {
		t.Errorf("the own app was sent %q", body)
	}
	if _, body := send(users, "GET", "https://id.contoso.se/", "", nil); body != "id.contoso.se|127.0.0.1||0" {
		t.Errorf("the service was sent %q", body)
	}

	// WebSocket, which the chat needs.
	c, err := tls.Dial("tcp", web, &tls.Config{RootCAs: pool, ServerName: "chatt.contoso.se", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "GET /api/v4/websocket HTTP/1.1\r\nHost: chatt.contoso.se\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n")
	if b, _ := io.ReadAll(c); !bytes.Contains(b, []byte("101 Switching")) || !bytes.HasSuffix(b, []byte("hello")) {
		t.Errorf("WebSocket: %q", b)
	}

	// socd controls it with its token, and an address it blocks is refused.
	if code, _ := send(socd, "GET", "https://waf.contoso.se/v1/blocks", "", nil); code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", code)
	}
	auth := []string{"Authorization", "Bearer " + token}
	if code, body := send(socd, "POST", "https://waf.contoso.se/v1/blocks", "application/json", strings.NewReader(`{"address":"127.0.0.1","reason":"test"}`), auth...); code >= 300 {
		t.Fatalf("block: %d %s", code, body)
	}
	if code, _ := send(users, "GET", "https://wiki.contoso.se/", "", nil); code != http.StatusForbidden {
		t.Errorf("a blocked address got %d", code)
	}
}
