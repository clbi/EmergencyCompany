package intranet

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

func publishBody(t *testing.T, d export.Document) string {
	t.Helper()
	b, err := json.Marshal(PublishRequest{Document: d, Data: d.Data})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDocuments(t *testing.T) {
	s, _ := newTestServer(t, testGuide, fakeDirectory{})
	anna := client{t, s.handler(), s.auth.StartSession("anna")}
	if _, body := anna.do("GET", "/", ""); strings.Contains(body, `id="documents"`) {
		t.Error("an empty heading for documents")
	}

	api := documentsAPI(s.docs, slog.New(slog.DiscardHandler))
	as := func(name, method, path, body string) int {
		t.Helper()
		ca, err := pki.NewCA("test")
		if err != nil {
			t.Fatal(err)
		}
		cert, err := ca.IssueKeyPair(name, pki.Client, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	d, err := export.NewDocument("crisis-plan", "What to do <first>", "plan.html", []byte("<script>alert(1)</script>"))
	if err != nil {
		t.Fatal(err)
	}
	// The file server also has a certificate from the conductor's CA.
	if code := as("filserver", "PUT", "/v1/documents", publishBody(t, d)); code != http.StatusForbidden {
		t.Errorf("another service published: %d", code)
	}
	if code := as("dirigent", "PUT", "/v1/documents", publishBody(t, d)); code != http.StatusNoContent {
		t.Fatalf("publish: %d", code)
	}
	bad := d
	bad.SHA256 = "../../settings.json"
	if code := as("dirigent", "PUT", "/v1/documents", publishBody(t, bad)); code != http.StatusBadRequest {
		t.Errorf("a wrong checksum was accepted: %d", code)
	}

	if _, body := anna.do("GET", "/", ""); !strings.Contains(body, "What to do &lt;first&gt;") || !strings.Contains(body, "/documents/"+d.ID) || !strings.Contains(body, "Crisis plan") {
		t.Errorf("the page lacks the document: %s", body)
	}
	if code, body := (client{t, s.handler(), ""}).do("GET", "/documents/"+d.ID, ""); code != http.StatusFound || strings.Contains(body, "alert") {
		t.Errorf("document without sign-in: %d", code)
	}
	r := httptest.NewRequest("GET", "/documents/"+d.ID, nil)
	r.AddCookie(&http.Cookie{Name: weblogin.CookieName("ec_intranet"), Value: anna.cookie})
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if w.Body.String() != string(d.Data) || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%v %s", w.Header(), w.Body)
	}
	if code := as("dirigent", "DELETE", "/v1/documents/"+d.ID, ""); code != http.StatusNoContent {
		t.Fatalf("take away: %d", code)
	}
	if code, _ := anna.do("GET", "/documents/"+d.ID, ""); code != http.StatusNotFound {
		t.Errorf("still there: %d", code)
	}
}

// The service itself: the conductor's API only answers those with a certificate from the conductor's CA.
func TestRunServesDocumentsAPI(t *testing.T) {
	ca, err := pki.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueKeyPair("intranet", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.EncodeKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		return l.Addr().String()
	}
	cfg, err := json.Marshal(Config{Listen: freeAddr(), Admin: freeAddr(), OIDC: &oidcclient.Config{Issuer: "https://id.example.com"}, Guide: testGuide})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPEM := pki.EncodeCert(ca.Cert)
	for name, data := range map[string][]byte{"config.json": cfg, "ca.crt": caPEM, "directory-ca.crt": caPEM, "tls.crt": pki.EncodeCert(cert.Leaf), "tls.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var c Config
	_ = json.Unmarshal(cfg, &c)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, &svc.Env{Log: slog.New(slog.DiscardHandler), ConfigDir: dir, DataDir: t.TempDir()})
	}()
	get := func(certs ...tls.Certificate) (*http.Response, error) {
		hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: certs}}}
		return hc.Get("https://" + c.Admin + "/v1/documents")
	}
	conductor, err := ca.IssueKeyPair(pki.ConductorName, pki.Client, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var res *http.Response
	for range 100 {
		if res, err = get(conductor); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("%s %s", res.Status, body)
	}
	if res, err := get(); err == nil {
		_ = res.Body.Close()
		t.Fatalf("without a certificate: %s", res.Status)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
