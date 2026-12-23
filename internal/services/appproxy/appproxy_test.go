package appproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/services/waf"
)

func TestHandler(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello")
			return
		}
		_, _ = fmt.Fprintf(w, "%s|%s|%s|%s", r.Host, r.URL.Path, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Host"))
	}))
	defer app.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := closed.Addr().String()
	_ = closed.Close()

	var failed []string
	h, err := Handler(Config{Apps: []App{
		{Name: "myapp", Host: "myapp.contoso.se", Upstream: strings.TrimPrefix(app.URL, "http://")},
		{Name: "guarded", Host: "guarded.contoso.se", Upstream: strings.TrimPrefix(app.URL, "http://"), Secret: "s"},
		{Name: "dead", Host: "dead.contoso.se", Upstream: dead}}}, func(host string, _ error) { failed = append(failed, host) })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	get := func(host string, header ...string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/path", nil)
		req.Host = host
		req.Header.Set("X-Forwarded-For", "6.6.6.6")
		if len(header) > 0 {
			req.Header.Set(waf.Header, header[0])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	// The name is not case sensitive and the client's own claim is dropped.
	if resp, body := get("MyApp.contoso.se:443"); resp.StatusCode != 200 || body != "MyApp.contoso.se:443|/path|127.0.0.1|MyApp.contoso.se:443" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp, _ := get("dead.contoso.se"); resp.StatusCode != http.StatusBadGateway || resp.Header.Get(StateHeader) != "down" || len(failed) != 1 {
		t.Fatalf("%d %v %v", resp.StatusCode, resp.Header, failed)
	}
	if resp, _ := get("other.contoso.se"); resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatal(resp.StatusCode)
	}

	// An app behind the web application firewall only answers it, and is told
	// the visitor's address, which the firewall has set.
	for _, h := range [][]string{nil, {"guess"}} {
		if resp, _ := get("guarded.contoso.se", h...); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%v: %d", h, resp.StatusCode)
		}
	}
	if resp, body := get("guarded.contoso.se", "s"); resp.StatusCode != 200 || !strings.HasPrefix(body, "guarded.contoso.se|/path|6.6.6.6|") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}

	// WebSocket passes through.
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: myapp.contoso.se\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", resp, err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}

	if _, err := Handler(Config{Apps: []App{{Host: "a", Upstream: "b"}, {Host: "A", Upstream: "c"}}}, nil); err == nil {
		t.Fatal("the same name twice was accepted")
	}
}
