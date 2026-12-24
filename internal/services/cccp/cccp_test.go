package cccp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
)

const token = "0123456789abcdefghijklmnopqrstuv"

func TestEnv(t *testing.T) {
	cfg := Config{Listen: ":8443", BaseURL: "https://cccp.exempel.se/", Database: "postgres://cccp:x@ec-cccp-db:5432/cccp",
		EnrollmentToken: token, AdminPassword: "reservlosenord1",
		OIDC: &OIDC{Issuer: "https://id.exempel.se", ClientID: "cccp", ClientSecret: "hemligt", AdminGroups: []string{"admins"}}}
	e, err := Env(cfg, "/etc/ec", "/data")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(e, "\n")
	for _, want := range []string{"CCCP_LISTEN=127.0.0.1:8080", "CCCP_BASE_URL=https://cccp.exempel.se\n", "CCCP_DATA_DIR=/data/vuln",
		"CCCP_OIDC_ADMIN_VALUES=admins", "CCCP_OIDC_SCOPES=openid,profile,email,groups", "SSL_CERT_DIR=/etc/ssl/certs:/etc/ec",
		"CCCP_ENROLLMENT_TOKEN=" + token} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	bad := []func(*Config){
		func(c *Config) { c.BaseURL = "http://cccp.exempel.se" },
		func(c *Config) { c.Database = "mysql://x" },
		func(c *Config) { c.EnrollmentToken = "kort" },
		func(c *Config) { c.AdminPassword, c.OIDC = "", nil },
		func(c *Config) { c.OIDC = &OIDC{Issuer: "https://id.exempel.se", ClientID: "cccp", ClientSecret: "x"} },
		func(c *Config) { c.Listen = "8443" },
	}
	for i, f := range bad {
		c := cfg
		f(&c)
		if _, err := Env(c, "/etc/ec", "/data"); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

// TestNotAnswering checks that people get a page, not a blank one, while
// cccp-server is not listening.
func TestNotAnswering(t *testing.T) {
	h := Proxy(freePort(t), slog.New(slog.DiscardHandler))
	for _, c := range []struct {
		method, accept, contentType string
		refresh                     bool
	}{
		{http.MethodGet, "text/html,*/*;q=0.8", "text/html", true},
		{http.MethodPost, "text/html,*/*;q=0.8", "text/html", false},
		{http.MethodPost, "application/json", "text/plain", false},
	} {
		r := httptest.NewRequest(c.method, "/", nil)
		r.Header.Set("Accept", c.accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body := w.Body.String()
		if w.Code != http.StatusBadGateway || !strings.HasPrefix(w.Header().Get("Content-Type"), c.contentType) ||
			!strings.Contains(body, "CCCP Server") || strings.Contains(body, "http-equiv") != c.refresh || strings.Contains(body, "%!") {
			t.Errorf("%s %s: %d %s\n%s", c.method, c.accept, w.Code, w.Header().Get("Content-Type"), body)
		}
	}
}

// TestWithRealServer starts a real cccp-server behind the service and lets
// the CCCP tool audit this computer and send the report there. Needs
// EC_CCCP_BIN (make cccp), EC_CCCP_TOOL (bin/cccp/wincompliance-tool.zip) and
// EC_CCCP_DATABASE (an empty PostgreSQL database).
func TestWithRealServer(t *testing.T) {
	bin, tool, db := os.Getenv("EC_CCCP_BIN"), os.Getenv("EC_CCCP_TOOL"), os.Getenv("EC_CCCP_DATABASE")
	if bin == "" || tool == "" || db == "" {
		t.Skip("EC_CCCP_BIN, EC_CCCP_TOOL and EC_CCCP_DATABASE are required")
	}
	t.Setenv("EC_CCCP_BIN", bin)
	ca, err := pki.NewCA("Test-CA")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := ca.Issue(&key.PublicKey, "cccp", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	conf, data := t.TempDir(), t.TempDir()
	listen, backend := freePort(t), freePort(t)
	base := "https://" + listen
	cfg := Config{Listen: listen, Backend: backend, BaseURL: base, Database: db, EnrollmentToken: token,
		AdminPassword: "reservlosenord1", VulnOffline: true}
	for n, b := range map[string][]byte{"config.json": mustJSON(t, cfg), "tls.crt": pki.EncodeCert(crt), "tls.key": keyPEM,
		"ca.crt": pki.EncodeCert(ca.Cert)} {
		if err := os.WriteFile(filepath.Join(conf, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Service.Run(ctx, &svc.Env{Log: slog.New(slog.NewTextHandler(os.Stderr, nil)), ConfigDir: conf, DataDir: data})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool()}}}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		resp, err := hc.Get(base + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatalf("the service exited: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("cccp-server does not answer: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	// This computer audits itself and sends the report.
	r := &cccpscan.Runner{StateDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	if err := r.InstallTool(tool); err != nil {
		t.Fatal(err)
	}
	if err := r.Configure(cccpscan.Settings{Server: base, Token: token, CA: string(pki.EncodeCert(ca.Cert))}); err != nil {
		t.Fatal(err)
	}
	if st := r.Scan(ctx); !st.OK {
		t.Fatalf("skanningen: %s", st.Error)
	}
	// A second scan uses the machine's own key.
	if err := r.Configure(cccpscan.Settings{Server: base, Token: strings.Repeat("x", 24), CA: string(pki.EncodeCert(ca.Cert))}); err != nil {
		t.Fatal(err)
	}
	if st := r.Scan(ctx); !st.OK {
		t.Fatalf("second scan (with the machine's key): %s", st.Error)
	}

	// The computer shows among the assets.
	resp, err := hc.PostForm(base+"/login/local", url.Values{"username": {"admin"}, "password": {"reservlosenord1"}, "next": {"/assets"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	host, _ := os.Hostname()
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(body)), strings.ToLower(strings.SplitN(host, ".", 2)[0])) {
		t.Fatalf("the computer %s is missing among the assets (%s):\n%.2000s", host, resp.Status, body)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
