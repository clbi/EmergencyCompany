package pki

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMutualTLS(t *testing.T) {
	ca, err := NewCA("test-dirigent")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewCA("annan")
	srvCert, _ := ca.IssueKeyPair("vard1", Server, []string{"127.0.0.1"}, time.Hour)
	cliCert, _ := ca.IssueKeyPair("dirigent", Client, nil, time.Hour)
	badCert, _ := other.IssueKeyPair("intruder", Client, nil, time.Hour)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	get := func(c tls.Certificate) error {
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13}}}
		resp, err := cl.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(cliCert); err != nil {
		t.Fatalf("giltigt klientcert avvisades: %v", err)
	}
	if err := get(badCert); err == nil {
		t.Fatal("client cert from the wrong CA accepted")
	}
}

func TestLoadOrCreateCAIsStable(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateCA(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateCA(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(a.Cert) != Fingerprint(b.Cert) {
		t.Fatal("the CA was recreated")
	}
}
