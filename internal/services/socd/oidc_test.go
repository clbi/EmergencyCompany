package socd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/idp"
)

// directory has users (uid -> groups) who all have the password "secret".
type directory map[string][]string

func (d directory) Authenticate(uid, pw string) (idp.Identity, error) {
	if pw != "secret" {
		return idp.Identity{}, idp.ErrBadCredentials
	}
	return d.Lookup(uid)
}

func (d directory) Lookup(uid string) (idp.Identity, error) {
	g, ok := d[uid]
	if !ok {
		return idp.Identity{}, idp.ErrNoUser
	}
	return idp.Identity{UID: uid, Name: uid, Groups: g}, nil
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// TestSignInWithRealSocd signs in to a real socd, started with the arguments
// from Args, via the real identity service. Requires EC_SOCD_BIN (make socd).
func TestSignInWithRealSocd(t *testing.T) {
	bin := os.Getenv("EC_SOCD_BIN")
	if bin == "" {
		t.Skip("EC_SOCD_BIN is not set")
	}
	ca, err := pki.NewCA("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueKeyPair("localhost", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	web := freeAddr(t)
	origin := "https://" + web

	ts := httptest.NewUnstartedServer(nil)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	defer ts.Close()
	srv, err := idp.NewServer(idp.Config{Issuer: ts.URL, Company: "Exempel AB", Clients: []idp.Client{{ID: "socd", Name: "socd",
		SecretSHA256: idp.HashSecret("client-secret"), RedirectURIs: []string{origin + CallbackPath}, Groups: []string{"admins"}}}},
		directory{"anna": {"admins"}, "bertil": {"ekonomi"}}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()

	conf, data := t.TempDir(), t.TempDir()
	keyPEM, _ := pki.EncodeKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	hash, _ := bcrypt.GenerateFromPassword([]byte("fallback-password"), bcrypt.MinCost)
	for name, b := range map[string][]byte{"tls.crt": pki.EncodeCert(cert.Leaf), "tls.key": keyPEM, "ca.crt": pki.EncodeCert(ca.Cert),
		"web-password": hash, "oidc-secret": []byte("client-secret\n")} {
		if err := os.WriteFile(filepath.Join(conf, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args, err := Args(Config{Syslog: freeAddr(t), Web: web, Origin: origin,
		OIDC: &OIDC{Issuer: ts.URL, ClientID: "socd", Groups: []string{"admins"}}}, conf, data)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	defer stop()

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}
	read := func(r *http.Response, err error) (string, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return r.Request.URL.String(), string(b)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		r, err := browser().Get(origin + "/login")
		if err == nil {
			_ = r.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("socd did not start: %v\n%s", err, out.String())
		}
	}

	reqRE := regexp.MustCompile(`name="req" value="([^"]+)"`)
	skipRE := regexp.MustCompile(`<a href="([^"]+)"[^>]*id="skip"`)
	signIn := func(user string) (*http.Client, string, string) {
		t.Helper()
		c := browser()
		_, page := read(c.Get(origin + "/oidc/login"))
		m := reqRE.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("not the identity service's sign-in page: %s", page)
		}
		at, page := read(c.PostForm(ts.URL+"/login", url.Values{"req": {html.UnescapeString(m[1])}, "username": {user}, "password": {"secret"}}))
		if m := skipRE.FindStringSubmatch(page); m != nil { // the offer to create a passkey
			u, _ := url.Parse(at)
			next, _ := u.Parse(html.UnescapeString(m[1]))
			at, page = read(c.Get(next.String()))
		}
		return c, at, page
	}

	c, at, page := signIn("anna")
	if !strings.HasPrefix(at, origin+CallbackPath) {
		t.Fatalf("anna ended up at %s: %s", at, page)
	}
	if at, _ := read(c.Get(origin + "/alerts")); at != origin+"/alerts" {
		t.Errorf("anna is not signed in, was sent to %s", at)
	}

	c, _, _ = signIn("bertil")
	if at, _ := read(c.Get(origin + "/alerts")); at != origin+"/login" {
		t.Errorf("bertil is not in admins but reached %s", at)
	}

	// The fallback password works, socd's own passkeys are off.
	_, page = read(browser().Get(origin + "/login"))
	if !strings.Contains(page, `name="password"`) || strings.Contains(page, `id="passkey-login"`) {
		t.Errorf("the sign-in page: %s", page)
	}
}
