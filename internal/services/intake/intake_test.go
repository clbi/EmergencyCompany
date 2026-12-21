package intake

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/svc"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// The whole way: a collector hands in a sealed package, and only the
// conductor can see and fetch it.
func TestOneWay(t *testing.T) {
	own, err := pki.NewCA("receiver")
	if err != nil {
		t.Fatal(err)
	}
	hostsCA, err := pki.NewCA("hosts")
	if err != nil {
		t.Fatal(err)
	}
	client := func(name string) []tls.Certificate {
		c, err := hostsCA.IssueKeyPair(name, pki.Client, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return []tls.Certificate{c}
	}
	key, err := pki.EncodeKey(own.Key)
	if err != nil {
		t.Fatal(err)
	}
	token := "token"
	sum := sha256.Sum256([]byte(token))
	cfg := Config{Listen: freeAddr(t), Admin: freeAddr(t), TokenSHA256: hex.EncodeToString(sum[:])}
	cfgJSON, _ := json.Marshal(cfg)
	dir := t.TempDir()
	for n, b := range map[string][]byte{"config.json": cfgJSON, "tls.crt": pki.EncodeCert(own.Cert), "tls.key": key, "admin-ca.crt": pki.EncodeCert(hostsCA.Cert)} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Service.Run(ctx, &svc.Env{ConfigDir: dir, DataDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	k, err := export.NewSealKey("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	data, err := export.WriteSealed(export.New("test"), k)
	if err != nil {
		t.Fatal(err)
	}
	code, err := ParseCode("  " + Code{Addr: cfg.Listen, Fingerprint: Fingerprint(own.Cert), Token: token}.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if err = code.Send(ctx, "day.ecx", data); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}

	conductor := Admin{Addr: cfg.Admin, Fingerprint: code.Fingerprint, Certificates: client(pki.ConductorName)}
	list, err := conductor.List(ctx)
	if err != nil || len(list) != 1 || !strings.HasSuffix(list[0].Name, "-day.ecx") || time.Since(list[0].Received) > time.Minute {
		t.Fatalf("%+v %v", list, err)
	}
	got, err := conductor.Get(ctx, list[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := export.Read(got, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, err := conductor.Get(ctx, "20260101T000000000-none.ecx"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a package that does not exist: %v", err)
	}
	if _, err := (Admin{Addr: cfg.Admin, Fingerprint: code.Fingerprint, Certificates: client("router")}).List(ctx); err == nil {
		t.Error("another client than the conductor could list")
	}
	if _, err := (Admin{Addr: cfg.Admin, Fingerprint: code.Fingerprint}).List(ctx); err == nil {
		t.Error("a client without a certificate could list")
	}

	// Nothing but handing in works from the outside.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: pinned(code.Fingerprint)}}
	defer hc.CloseIdleConnections()
	for _, m := range []string{http.MethodGet, http.MethodDelete, http.MethodPost} {
		for _, p := range []string{"/v1/packages", "/v1/packages/" + list[0].Name, "/"} {
			req, _ := http.NewRequest(m, "https://"+cfg.Listen+p, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode < 400 {
				t.Errorf("%s %s: %s", m, p, res.Status)
			}
		}
	}
	bad := code
	bad.Token = "guess"
	if err := bad.Send(ctx, "x.ecx", data); err == nil || !strings.Contains(err.Error(), "wrong token") {
		t.Errorf("wrong token: %v", err)
	}
	bad = code
	bad.Fingerprint = strings.Repeat("0", 64)
	if err := bad.Send(ctx, "x.ecx", data); err == nil || !strings.Contains(err.Error(), "another certificate") {
		t.Errorf("wrong receiver: %v", err)
	}
	if err := code.Send(ctx, "x.ecx", []byte(strings.Repeat("plain text ", 20))); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Errorf("not encrypted: %v", err)
	}
	if err := code.Send(ctx, "..%2fx.ecx", data); err == nil {
		t.Error("a path in the name was accepted")
	}
	if list, err := conductor.List(ctx); err != nil || len(list) != 1 {
		t.Fatalf("something denied was kept: %+v %v", list, err)
	}
}

func TestLimits(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	st := &store{dir: t.TempDir(), log: slog.New(slog.DiscardHandler), now: func() time.Time { return now }}
	k, err := export.NewSealKey("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	data, err := export.WriteSealed(export.New("test"), k)
	if err != nil {
		t.Fatal(err)
	}
	put := func() error {
		now = now.Add(time.Second)
		return st.put("p.ecx", strings.NewReader(string(data)))
	}
	for range maxPerDay {
		if err := put(); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(); !errors.Is(err, errTooMany) {
		t.Fatalf("too many in a day: %v", err)
	}
	for range keepDays + 3 {
		now = now.AddDate(0, 0, 1)
		if err := put(); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.list()
	if err != nil || len(list) != keepDays || !list[0].Received.Equal(now) {
		t.Fatalf("%d packages, newest %v, %v", len(list), list[0].Received, err)
	}
}

func TestParseCode(t *testing.T) {
	good := Code{Addr: "203.0.113.7:7446", Fingerprint: strings.Repeat("a", 64), Token: "t"}
	if c, err := ParseCode(good.String()); err != nil || c != good {
		t.Fatalf("%+v %v", c, err)
	}
	for _, s := range []string{"", "ec-intake-1.", good.String()[:40], "x" + good.String(), Code{Addr: "no-port", Fingerprint: good.Fingerprint, Token: "t"}.String()} {
		if _, err := ParseCode(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}
