package logging

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

// syslogd is a small syslog receiver over TLS that requires client certificates,
// like socd.
type syslogd struct {
	ln    net.Listener
	mu    sync.Mutex
	msgs  []string
	cns   []string
	conns []net.Conn
}

// dropAll closes all connections, as when socd is restarted.
func (s *syslogd) dropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

type testPKI struct {
	ca       *pki.CA
	settings func(addr string) Settings
}

func newPKI(t *testing.T) testPKI {
	t.Helper()
	ca, err := pki.NewCA("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.IssueKeyPair("vard-1", pki.Client, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.EncodeKey(client.PrivateKey.(*ecdsa.PrivateKey))
	return testPKI{ca: ca, settings: func(addr string) Settings {
		return Settings{Address: addr, ServerName: "soc.exempel.se", CA: string(pki.EncodeCert(ca.Cert)),
			Cert: string(pki.EncodeCert(client.Leaf)), Key: string(key)}
	}}
}

func startSyslogd(t *testing.T, p testPKI) *syslogd {
	t.Helper()
	srv, err := p.ca.IssueKeyPair("soc", pki.Server, []string{"soc.exempel.se"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srv},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.ca.Pool()})
	if err != nil {
		t.Fatal(err)
	}
	s := &syslogd{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go s.serve(c.(*tls.Conn))
		}
	}()
	return s
}

func (s *syslogd) serve(c *tls.Conn) {
	defer func() { _ = c.Close() }()
	if c.Handshake() != nil {
		return
	}
	cn := c.ConnectionState().PeerCertificates[0].Subject.CommonName
	r := bufio.NewReader(c)
	for {
		n, err := r.ReadString(' ')
		if err != nil {
			return
		}
		size, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		s.mu.Lock()
		s.msgs = append(s.msgs, string(buf))
		s.cns = append(s.cns, cn)
		s.mu.Unlock()
	}
}

func (s *syslogd) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.msgs...)
}

func TestBuffersUntilConfiguredThenSendsSyslog(t *testing.T) {
	p := newPKI(t)
	srv := startSyslogd(t, p)
	dir := t.TempDir()
	exp, err := NewExporter(dir, "dirigent")
	if err != nil {
		t.Fatal(err)
	}
	exp.SetHostname("dirigent-1")
	var local bytes.Buffer
	log := New(Options{Component: "dirigent", Output: &local, Exporter: exp})
	log.WithGroup("step").Info("starting", "id", "dns", "attempt", 1)

	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(srv.got()) != 0 {
		t.Fatal("sent before socd was set up")
	}
	if !strings.Contains(local.String(), `"msg":"starting"`) {
		t.Fatalf("local log missing: %s", local.String())
	}

	if err := exp.Configure(p.settings(srv.ln.Addr().String())); err != nil {
		t.Fatal(err)
	}
	log.Warn("second line\nwith line break", "path", "/a b")
	if err := exp.Write(Record{Time: time.Now(), Level: "ERROR", Msg: "from the container", App: "ec-mattermost"}); err != nil {
		t.Fatal(err)
	}
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(srv.got()) == 3 })
	msgs := srv.got()
	if !strings.HasPrefix(msgs[0], "<134>1 ") || !strings.Contains(msgs[0], " dirigent-1 dirigent - - - starting ") ||
		!strings.Contains(msgs[0], "step.id=dns") || !strings.Contains(msgs[0], "step.attempt=1") || !strings.Contains(msgs[0], "component=dirigent") {
		t.Fatalf("first: %q", msgs[0])
	}
	if !strings.HasPrefix(msgs[1], "<132>1 ") || !strings.Contains(msgs[1], "second line with line break") || !strings.Contains(msgs[1], `path="/a b"`) {
		t.Fatalf("andra: %q", msgs[1])
	}
	if !strings.HasPrefix(msgs[2], "<131>1 ") || !strings.Contains(msgs[2], " dirigent-1 ec-mattermost - - - from the container") {
		t.Fatalf("tredje: %q", msgs[2])
	}
	srv.mu.Lock()
	if srv.cns[0] != "vard-1" {
		t.Fatalf("klientcertifikat: %v", srv.cns)
	}
	srv.mu.Unlock()

	// The buffer is empty after a successful export.
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(srv.got()) != 3 {
		t.Fatal("sent the same entries again")
	}

	// The settings remain after a restart.
	exp2, _ := NewExporter(dir, "dirigent")
	if !exp2.Configured() {
		t.Fatal("the settings were not saved")
	}
}

func TestKeepsRecordsWhenSocdIsDown(t *testing.T) {
	p := newPKI(t)
	// An address where nobody listens.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	_ = l.Close()

	exp, _ := NewExporter(t.TempDir(), "vardagent")
	if err := exp.Configure(p.settings(dead)); err != nil {
		t.Fatal(err)
	}
	log := New(Options{Component: "vardagent", Exporter: exp})
	log.Error("one")
	if err := exp.Flush(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	log.Info("two")

	srv := startSyslogd(t, p)
	if err := exp.Configure(p.settings(srv.ln.Addr().String())); err != nil {
		t.Fatal(err)
	}
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(srv.got()) == 2 })
	if m := srv.got(); !strings.Contains(m[0], " one ") || !strings.Contains(m[1], " two ") {
		t.Fatalf("ordning: %q", m)
	}
}

// The timer in Run and the step that sets up socd flush at the same time.
func TestFlushesAtTheSameTimeSendEverythingOnce(t *testing.T) {
	p := newPKI(t)
	srv := startSyslogd(t, p)
	exp, err := NewExporter(t.TempDir(), "dirigent")
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Configure(p.settings(srv.ln.Addr().String())); err != nil {
		t.Fatal(err)
	}
	const flushers, each = 4, 50
	var wg sync.WaitGroup
	for i := range flushers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range each {
				if err := exp.Write(Record{Time: time.Now(), Level: "INFO", Msg: "entry " + strconv.Itoa(i*each+j) + "."}); err != nil {
					t.Error(err)
				}
				if err := exp.Flush(context.Background()); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	waitFor(t, func() bool { return len(srv.got()) >= flushers*each })
	time.Sleep(100 * time.Millisecond)
	seen := map[string]bool{}
	for _, m := range srv.got() {
		_, msg, _ := strings.Cut(m, " - - - ")
		if seen[msg] {
			t.Errorf("sent twice: %s", msg)
		}
		seen[msg] = true
	}
	if len(seen) != flushers*each {
		t.Errorf("%d of %d entries arrived", len(seen), flushers*each)
	}
}

func TestReconnectsWhenSocdDropsTheConnection(t *testing.T) {
	p := newPKI(t)
	srv := startSyslogd(t, p)
	exp, _ := NewExporter(t.TempDir(), "dirigent")
	_ = exp.Configure(p.settings(srv.ln.Addr().String()))
	defer exp.Close()
	for i, msg := range []string{"first", "second", "third"} {
		_ = exp.Write(Record{Level: "INFO", Msg: msg})
		if err := exp.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return len(srv.got()) == i+1 })
		if i == 0 {
			srv.dropAll()
			time.Sleep(50 * time.Millisecond)
		}
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.conns) != 1 {
		t.Fatalf("expected the connection to be reused after reconnecting, got %d", len(srv.conns))
	}
}

func TestRejectsWrongServer(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	srv := startSyslogd(t, other) // certificate from another CA
	exp, _ := NewExporter(t.TempDir(), "dirigent")
	_ = exp.Configure(p.settings(srv.ln.Addr().String()))
	_ = exp.Write(Record{Level: "INFO", Msg: "hemligt"})
	if err := exp.Flush(context.Background()); err == nil {
		t.Fatal("sent to a server that is not socd")
	}
	if len(srv.got()) != 0 {
		t.Fatal("posten kom fram")
	}
}

func TestFormat(t *testing.T) {
	ts := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	got := Format(Record{Time: ts, Level: "INFO", Msg: "hej", Attrs: map[string]any{"b": "x y", "a": 2, "c": ""}}, "dns tjänst", "")
	want := `<134>1 2026-12-20T18:00:00Z - dns_tjnst - - - hej a=2 b="x y" c=""`
	if got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

// TestRealSocd sends to a real socd when EC_SOCD_BIN points to the binary.
func TestRealSocd(t *testing.T) {
	bin := os.Getenv("EC_SOCD_BIN")
	if bin == "" {
		t.Skip("EC_SOCD_BIN is not set")
	}
	p := newPKI(t)
	dir := t.TempDir()
	srv, _ := p.ca.IssueKeyPair("soc", pki.Server, []string{"soc.exempel.se"}, time.Hour)
	key, _ := pki.EncodeKey(srv.PrivateKey.(*ecdsa.PrivateKey))
	write := func(name, s string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	cmd := exec.Command(bin, "serve", "-data", filepath.Join(dir, "data"), "-tls", addr, "-web", "",
		"-cert", write("tls.crt", string(pki.EncodeCert(srv.Leaf))), "-key", write("tls.key", string(key)),
		"-client-ca", write("ca.crt", string(pki.EncodeCert(p.ca.Cert))), "-rules", filepath.Join(dir, "rules"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	exp, _ := NewExporter(t.TempDir(), "dirigent")
	exp.SetHostname("dirigent-1")
	_ = exp.Configure(p.settings(addr))
	log := New(Options{Component: "dirigent", Exporter: exp})
	log.Warn("failed sign-in", "user", "anna")
	waitFor(t, func() bool { return exp.Flush(context.Background()) == nil })

	var ev map[string]any
	waitFor(t, func() bool {
		o, err := exec.Command(bin, "search", "-data", filepath.Join(dir, "data"), "-since", "1h", "-json", "failed").Output()
		if err != nil || len(bytes.TrimSpace(o)) == 0 {
			return false
		}
		return json.Unmarshal(bytes.SplitN(o, []byte("\n"), 2)[0], &ev) == nil
	})
	b, _ := json.Marshal(ev)
	for _, want := range []string{"dirigent-1", "failed sign-in", "anna", "cn=vard-1"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %q in %s\nsocd: %s", want, b, out.String())
		}
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timeout")
}
