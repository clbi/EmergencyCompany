package pairing

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func TestPairingEndToEnd(t *testing.T) {
	dir := t.TempDir()
	codes := make(chan string, 10)
	h := &Host{Dir: dir, Hostname: "vard1", OnCode: func(c string) { codes <- c }}
	addr := freeAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx, addr) }()
	code := <-codes
	ca, _ := pki.NewCA("dirigent")

	// Wait until the host listens.
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, err := Pair(ctx, ca, addr, wrong); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("expected ErrWrongCode, got %v", err)
	}
	if Paired(dir) {
		t.Fatal("the host was paired with the wrong code")
	}
	res, err := Pair(ctx, ca, addr, code)
	if err != nil {
		t.Fatal(err)
	}
	if res.Hostname != "vard1" {
		t.Fatalf("%+v", res)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !Paired(dir) {
		t.Fatal("the certificates were not saved")
	}

	// With the saved certificates the host agent's API must be reachable with the conductor's client cert.
	srvCert, err := tls.LoadX509KeyPair(dir+"/vard.crt", dir+"/vard.key")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(vardagent.Handler(nil, func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: "vard1"} }, nil))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	cli, _ := ca.IssueKeyPair("dirigent", pki.Client, nil, time.Hour)
	c := agentapi.NewClient(srv.URL, &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{cli}, MinVersion: tls.VersionTLS13})
	if info, err := c.Info(ctx); err != nil || info.Hostname != "vard1" {
		t.Fatalf("%+v %v", info, err)
	}
}

func TestCodeRotatesAfterTooManyAttempts(t *testing.T) {
	codes := make(chan string, 10)
	h := &Host{Dir: t.TempDir(), Hostname: "vard2", OnCode: func(c string) { codes <- c }}
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = h.Run(ctx, addr) }()
	first := <-codes
	ca, _ := pki.NewCA("angripare")
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < MaxAttempts; i++ {
		_, _ = Pair(ctx, ca, addr, "999999x")
	}
	select {
	case second := <-codes:
		if second == first && first != "" {
			t.Log("the new code happened to be the same")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the code was not changed")
	}
}

func TestDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	d := &Discovery{}
	go func() { _ = d.Listen(ctx, addr) }()
	time.Sleep(50 * time.Millisecond)
	go func() {
		_ = Announce(ctx, addr, Announcement{Hostname: "vard3", Port: PairPort}, 50*time.Millisecond)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hs := d.Hosts(time.Minute); len(hs) == 1 && hs[0].Hostname == "vard3" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("did not find the host: %+v", d.Hosts(time.Minute))
}

func TestBroadcastOf(t *testing.T) {
	for in, want := range map[string]string{"10.20.0.2/24": "10.20.0.255", "192.168.5.33/27": "192.168.5.63", "10.0.0.1/31": "<nil>"} {
		ip, n, _ := net.ParseCIDR(in)
		n.IP = ip
		if got := broadcastOf(n).String(); got != want {
			t.Errorf("%s: %s, ville ha %s", in, got, want)
		}
	}
}
