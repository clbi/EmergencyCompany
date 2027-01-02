package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostfw"
	"github.com/clbi/emergencycompany/internal/pki"
)

// The certificate is taken from the secrets, and a new one is used at once.
func TestGitCertificate(t *testing.T) {
	f := newProposalFixture(t)
	secs, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.env.Secrets = secs
	srv := httptest.NewUnstartedServer(f.ms.gitHandler())
	srv.TLS = &tls.Config{GetCertificate: f.env.gitCertificate()}
	srv.StartTLS()
	defer srv.Close()
	// httptest adds a certificate of its own, which would answer instead.
	srv.TLS.Certificates = nil
	ca, err := pki.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	get := func() (*http.Response, error) {
		hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "git.contoso.se"}}}
		resp, err := hc.Get(srv.URL + "/company.git/info/refs?service=git-upload-pack")
		if err == nil {
			_ = resp.Body.Close()
		}
		return resp, err
	}
	if _, err := get(); err == nil {
		t.Fatal("connected without a certificate")
	}
	for i := range 2 {
		c, err := ca.IssueKeyPair("git", pki.Server, []string{"git.contoso.se"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		key, err := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.env.storePair(gitCert, string(pki.EncodeCert(c.Leaf)), string(key)); err != nil {
			t.Fatal(err)
		}
		resp, err := get()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusUnauthorized || !resp.TLS.PeerCertificates[0].Equal(c.Leaf) {
			t.Fatalf("certificate %d: %s", i, resp.Status)
		}
	}
}

func TestConductorAddr(t *testing.T) {
	ap, _ := conductor.PlanAddresses("10.20.0.0/24")
	s := &conductor.Site{Domain: "contoso.se", Addr: ap}
	env := &Env{GUIURLs: func() []string { return []string{"http://192.168.1.7:8080", "http://10.20.0.3:8080"} }}
	if a, gui, err := env.conductorAddr(s); err != nil || a.String() != "10.20.0.3" || gui != "http://10.20.0.3:8080" {
		t.Errorf("%v %s %v", a, gui, err)
	}
	env.GUIURLs = func() []string { return []string{"http://192.168.1.7:8080"} }
	if _, _, err := env.conductorAddr(s); err == nil {
		t.Error("an address outside the company network was accepted")
	}
}

// Both firewalls let git clients in.
func TestGitPortIsOpen(t *testing.T) {
	b, err := os.ReadFile("../../image/mkosi.extra/usr/lib/emergencycompany/firewall-conductor.nft")
	if err != nil {
		t.Fatal(err)
	}
	for _, rules := range []string{string(b), hostfw.ConductorPorts} {
		if !strings.Contains(rules, "tcp dport "+gitPort+" accept") {
			t.Errorf("port %s is closed in\n%s", gitPort, rules)
		}
	}
}
