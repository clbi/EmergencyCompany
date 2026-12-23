package hosts

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

func TestRegistryPersists(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("vard1", "10.20.0.5", 7443, "abc"); err != nil {
		t.Fatal(err)
	}
	r2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l := r2.List()
	if len(l) != 1 || l[0].APIAddr != "10.20.0.5:7443" {
		t.Fatalf("%+v", l)
	}
	if r2.CA().Cert.SerialNumber.Cmp(r.CA().Cert.SerialNumber) != 0 {
		t.Fatal("the CA was recreated")
	}
	if _, err := r2.Client("vard1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Client("unknown"); err == nil {
		t.Fatal("expected an error")
	}
}

// A host is recognised by its name, so that it is reached after its address
// has changed; another machine at that address is not (ADR 0036).
func TestClientAfterNewAddress(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := r.CA().IssueKeyPair("vard1", pki.Server, []string{"10.20.0.2", "vard1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"hostname":"vard1"}`)) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: r.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	for _, name := range []string{"vard1", "vard2"} {
		if err := r.Add(name, "10.20.0.2", addr.Port, "x"); err != nil {
			t.Fatal(err)
		}
		if err := r.SetAddr(name, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		c, err := r.Client(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Info(context.Background()); (err == nil) != (name == "vard1") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
