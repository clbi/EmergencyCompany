package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func testPolicy() Policy {
	return Policy{Domain: "exempel.lan", Networks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
}

func TestPolicyCheck(t *testing.T) {
	p := testPolicy()
	ok := []string{"exempel.lan", "www.exempel.lan", "A.Exempel.LAN.", "10.20.0.5", "*.exempel.lan"}
	bad := []string{"exempel.se", "evilexempel.lan", "10.21.0.5", "a..exempel.lan", "a_b.exempel.lan", "x.*.exempel.lan", ""}
	for _, n := range ok {
		if err := p.Check(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range bad {
		if p.Check(n) == nil {
			t.Errorf("%q was accepted", n)
		}
	}
}

func csrFor(t *testing.T, names ...string) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.CertificateRequest{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	return csr, key
}

func TestCASignAndReload(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir, "Exempel AB CA", testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Cert.IsCA || ca.Cert.PermittedDNSDomains[0] != "exempel.lan" {
		t.Fatalf("the CA certificate lacks name constraints: %+v", ca.Cert.PermittedDNSDomains)
	}
	csr, _ := csrFor(t, "www.exempel.lan", "10.20.0.7")
	cert, err := ca.Sign(csr, 1000*24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(cert.NotAfter); d > 91*24*time.Hour {
		t.Errorf("too long validity was accepted: %v", d)
	}
	ca2, err := LoadOrCreate(dir, "annat", testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !ca2.Cert.Equal(ca.Cert) {
		t.Fatal("the CA was recreated instead of being read in")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca2.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "www.exempel.lan"}); err != nil {
		t.Fatal(err)
	}

	for _, names := range [][]string{{"www.exempel.se"}, {"www.exempel.lan", "8.8.8.8"}} {
		csr, _ := csrFor(t, names...)
		if _, err := ca.Sign(csr, 0, nil); err == nil {
			t.Errorf("%v signerades", names)
		}
	}
	csr, _ = csrFor(t, "a.exempel.lan", "b.exempel.lan")
	if _, err := ca.Sign(csr, 0, []string{"a.exempel.lan"}); err == nil {
		t.Error("CSR with more names than the order was signed")
	}
}

// When the company network changes, the CA allows the new addresses, and what it
// has already issued to names stays valid.
func TestCAInAnotherNetwork(t *testing.T) {
	dir := t.TempDir()
	old, err := LoadOrCreate(dir, "Exempel AB CA", testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	sign := func(ca *CA, names ...string) *x509.Certificate {
		csr, _ := csrFor(t, names...)
		c, err := ca.Sign(csr, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	before := sign(old, "www.exempel.lan")
	p := testPolicy()
	p.Networks = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	ca, err := LoadOrCreate(dir, "Exempel AB CA", p)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(dir, "Exempel AB CA", p)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Cert.Equal(old.Cert) || !again.Cert.Equal(ca.Cert) {
		t.Fatal("the CA certificate should be issued again exactly once")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	for name, c := range map[string]*x509.Certificate{"www.exempel.lan": before, "10.99.0.7": sign(ca, "a.exempel.lan", "10.99.0.7")} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Name constraints prevent a leaked CA key from being used for other domains,
// even if someone bypasses Sign.
func TestNameConstraintsEnforcedByVerifier(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir(), "Exempel AB CA", testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "bank.se"}, DNSNames: []string{"bank.se"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: "bank.se"}); err == nil {
		t.Fatal("certificate for a foreign domain was verified")
	}
}

// fakeWeb plays the web servers that the ACME server checks http-01 against.
type fakeWeb struct {
	mu    sync.Mutex
	files map[string]string
}

func (f *fakeWeb) fetch(_ context.Context, url string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.files[url]; ok {
		return v, nil
	}
	return "", errors.New("404")
}

func newACMEServer(t *testing.T) (*httptest.Server, *Server, *fakeWeb) {
	t.Helper()
	var srv *Server
	web := &fakeWeb{files: map[string]string{}}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { srv.Handler().ServeHTTP(w, r) }))
	ts.Start()
	t.Cleanup(ts.Close)
	var err error
	srv, err = NewServer(Config{Domain: "exempel.lan", Networks: []string{"10.20.0.0/24"}, BaseURL: ts.URL}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.ACME.fetch = web.fetch
	return ts, srv, web
}

func TestACMEEndToEnd(t *testing.T) {
	ts, srv, web := newACMEServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cl := &acme.Client{Key: key, DirectoryURL: ts.URL + "/acme/directory"}
	if _, err := cl.Register(ctx, &acme.Account{Contact: []string{"mailto:it@exempel.lan"}}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	// The same key gives the same account.
	if _, err := cl.GetReg(ctx, ""); err != nil {
		t.Fatal(err)
	}

	if _, err := cl.AuthorizeOrder(ctx, acme.DomainIDs("evil.se")); err == nil {
		t.Fatal("order for a foreign domain was accepted")
	}

	order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: "app.exempel.lan"}, {Type: "ip", Value: "10.20.0.9"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				chal = c
			}
		}
		if chal == nil {
			t.Fatal("no http-01 challenge")
		}
		resp, err := cl.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			t.Fatal(err)
		}
		web.mu.Lock()
		web.files["http://"+z.Identifier.Value+cl.HTTP01ChallengePath(chal.Token)] = resp
		web.mu.Unlock()
		if _, err := cl.Accept(ctx, chal); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.WaitAuthorization(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cl.WaitOrder(ctx, order.URI); err != nil {
		t.Fatal(err)
	}
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"app.exempel.lan"}, IPAddresses: []net.IP{net.ParseIP("10.20.0.9")}}, certKey)
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(ders) != 2 {
		t.Fatalf("the chain has %d certificates", len(ders))
	}
	leaf, _ := x509.ParseCertificate(ders[0])
	roots := x509.NewCertPool()
	roots.AddCert(srv.CA.Cert)
	for _, name := range []string{"app.exempel.lan", "10.20.0.9"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A CSR with other names than the order is rejected.
	order2, err := cl.AuthorizeOrder(ctx, acme.DomainIDs("app.exempel.lan"))
	if err != nil {
		t.Fatal(err)
	}
	if order2.Status != acme.StatusReady {
		// The authorization is not reused; approve again.
		for _, u := range order2.AuthzURLs {
			z, _ := cl.GetAuthorization(ctx, u)
			resp, _ := cl.HTTP01ChallengeResponse(z.Challenges[0].Token)
			web.mu.Lock()
			web.files["http://app.exempel.lan"+cl.HTTP01ChallengePath(z.Challenges[0].Token)] = resp
			web.mu.Unlock()
			if _, err := cl.Accept(ctx, z.Challenges[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := cl.WaitAuthorization(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
	}
	csr2, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"app.exempel.lan", "db.exempel.lan"}}, certKey)
	if _, _, err := cl.CreateOrderCert(ctx, order2.FinalizeURL, csr2, false); err == nil {
		t.Fatal("CSR with names outside the order was signed")
	}
}

func TestACMEFailedChallenge(t *testing.T) {
	ts, _, web := newACMEServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cl := &acme.Client{Key: key, DirectoryURL: ts.URL + "/acme/directory"}
	if _, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs("app.exempel.lan"))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := cl.GetAuthorization(ctx, order.AuthzURLs[0])
	web.mu.Lock()
	web.files["http://app.exempel.lan"+cl.HTTP01ChallengePath(z.Challenges[0].Token)] = "wrong"
	web.mu.Unlock()
	if _, err := cl.Accept(ctx, z.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.WaitAuthorization(ctx, order.AuthzURLs[0]); err == nil {
		t.Fatal("a wrong answer was approved")
	}
	if _, err := cl.WaitOrder(ctx, order.URI); err == nil {
		t.Fatal("the order became ready despite a failed challenge")
	}

	// Another key cannot read the order.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cl2 := &acme.Client{Key: other, DirectoryURL: ts.URL + "/acme/directory"}
	if _, err := cl2.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	if _, err := cl2.GetOrder(ctx, order.URI); err == nil {
		t.Fatal("another account could read the order")
	}
}

func TestACMERejectsReplayedNonce(t *testing.T) {
	ts, _, _ := newACMEServer(t)
	resp, err := http.Post(ts.URL+"/acme/new-account", "application/jose+json", strings.NewReader(`{"protected":"eyJub25jZSI6Inh4In0","payload":"","signature":""}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var p problem
	_ = json.NewDecoder(resp.Body).Decode(&p)
	if resp.StatusCode != 400 || !strings.HasSuffix(p.Type, "badNonce") {
		t.Fatalf("fick %d %q", resp.StatusCode, p.Type)
	}
	if resp.Header.Get("Replay-Nonce") == "" {
		t.Fatal("the error response lacks a new nonce")
	}
	h, err := http.Head(ts.URL + "/acme/new-nonce")
	if err != nil || h.Header.Get("Replay-Nonce") == "" {
		t.Fatalf("HEAD new-nonce: %v", err)
	}
}

// The admin API requires a client certificate from the admin CA.
func TestAdminSign(t *testing.T) {
	srv, err := NewServer(Config{Domain: "exempel.lan", Networks: []string{"10.20.0.0/24"}, BaseURL: "https://pki.exempel.lan"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Admin CA and a client certificate (the conductor).
	adminCA, _ := LoadOrCreate(t.TempDir(), "dirigent", Policy{})
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dirigent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cder, _ := x509.CreateCertificate(rand.Reader, ctmpl, adminCA.Cert, &ckey.PublicKey, adminCA.key)
	pool := x509.NewCertPool()
	pool.AddCert(adminCA.Cert)
	if _, err := srv.TLSConfig([]string{"127.0.0.1"}, pool); err == nil {
		t.Fatal("127.0.0.1 is outside the company network but was accepted")
	}
	tc, err := srv.TLSConfig([]string{"pki.exempel.lan"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tc
	ts.StartTLS()
	defer ts.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.CA.Cert)
	// The httptest server has its own certificate; with SNI ours is used.
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "pki.exempel.lan"}}}
	admin := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "pki.exempel.lan",
		Certificates: []tls.Certificate{{Certificate: [][]byte{cder}, PrivateKey: ckey}}}}}

	// /ca.crt is open and the server is verified against the company CA.
	resp, err := anon.Get(ts.URL + "/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Equal(buf.Bytes(), srv.CA.PEM()) {
		t.Fatal("/ca.crt gave the wrong content")
	}

	csr, _ := csrFor(t, "intranet.exempel.lan")
	body, _ := json.Marshal(SignRequest{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), ValidityDays: 30})
	resp, err = anon.Post(ts.URL+"/v1/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without client certificate: %d", resp.StatusCode)
	}
	resp, err = admin.Post(ts.URL+"/v1/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var sr SignResponse
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("with client certificate: %d", resp.StatusCode)
	}
	b, _ := pem.Decode([]byte(sr.Certificate))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNSNames[0] != "intranet.exempel.lan" || time.Until(c.NotAfter) > 31*24*time.Hour {
		t.Fatalf("wrong certificate: %v %v", c.DNSNames, c.NotAfter)
	}

	csr, _ = csrFor(t, "ignoreras.exempel.lan")
	body, _ = json.Marshal(SignRequest{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), Client: true, ClientName: "anna"})
	resp, err = admin.Post(ts.URL+"/v1/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	sr = SignResponse{}
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	_ = resp.Body.Close()
	b, _ = pem.Decode([]byte(sr.Certificate))
	if b == nil {
		t.Fatalf("klientcertifikat: %d", resp.StatusCode)
	}
	cc, _ := x509.ParseCertificate(b.Bytes)
	if cc.Subject.CommonName != "anna" || len(cc.DNSNames) != 0 || cc.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("wrong client certificate: %v %v %v", cc.Subject, cc.DNSNames, cc.ExtKeyUsage)
	}
	if _, err := cc.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}

	csr, _ = csrFor(t, "google.com")
	body, _ = json.Marshal(SignRequest{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))})
	resp, err = admin.Post(ts.URL+"/v1/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign name: %d", resp.StatusCode)
	}
}
