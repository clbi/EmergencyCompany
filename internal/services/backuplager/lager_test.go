package backuplager

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

type logBuf struct{ bytes.Buffer }

func newLager(t *testing.T) (*Lager, string, *logBuf, *pki.CA, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	lb := &logBuf{}
	l, err := New(dir, []string{"vard1", "dirigent"}, slog.New(slog.NewTextHandler(lb, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.NewCA("foretaget.se")
	srvCert, _ := ca.IssueKeyPair("backup", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(l)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return l, dir, lb, ca, srv
}

func client(t *testing.T, ca *pki.CA, cn string) *http.Client {
	c, err := ca.IssueKeyPair(cn, pki.Client, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{c}}}}
}

func do(t *testing.T, c *http.Client, method, url, body string) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func insertDisk(t *testing.T, dir, label string) {
	t.Helper()
	b, _ := json.Marshal(Marker{Label: label, Prepared: time.Now()})
	if err := os.WriteFile(filepath.Join(dir, MarkerFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

const blobID = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae" // sha256("foo")

func TestAppendOnly(t *testing.T) {
	_, dir, lb, ca, srv := newLager(t)
	insertDisk(t, dir, "EC-BACKUP-1")
	c := client(t, ca, "vard1")
	repo := srv.URL + "/foretag/"
	if code := do(t, c, http.MethodPost, repo+"?create=true", ""); code != http.StatusOK {
		t.Fatalf("create repository: %d", code)
	}
	if code := do(t, c, http.MethodPost, repo+"data/"+blobID, "foo"); code != http.StatusOK {
		t.Fatalf("add: %d", code)
	}
	if code := do(t, c, http.MethodHead, repo+"data/"+blobID, ""); code != http.StatusOK {
		t.Fatalf("read: %d", code)
	}
	if code := do(t, c, http.MethodDelete, repo+"data/"+blobID, ""); code != http.StatusForbidden {
		t.Fatalf("radering: %d, vill ha 403", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "foretag", "data", blobID[:2], blobID)); err != nil {
		t.Fatalf("the file was deleted: %v", err)
	}
	if !strings.Contains(lb.String(), "denied deletion of backup") {
		t.Fatalf("the delete attempt was not logged:\n%s", lb.String())
	}
}

func TestNoDisk(t *testing.T) {
	_, dir, lb, ca, srv := newLager(t)
	c := client(t, ca, "vard1")
	if code := do(t, c, http.MethodPost, srv.URL+"/foretag/?create=true", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("without disk: %d, want 503", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "foretag")); err == nil {
		t.Fatal("repository was created without a disk")
	}
	insertDisk(t, dir, "EC-BACKUP-2")
	if code := do(t, c, http.MethodPost, srv.URL+"/foretag/?create=true", ""); code != http.StatusOK {
		t.Fatalf("with disk: %d", code)
	}
	if !strings.Contains(lb.String(), "backup disk inserted") {
		t.Fatalf("inserted disk was not logged:\n%s", lb.String())
	}
	_ = os.Remove(filepath.Join(dir, MarkerFile))
	if code := do(t, c, http.MethodGet, srv.URL+"/foretag/config", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("urtagen disk: %d", code)
	}
	if !strings.Contains(lb.String(), "backup disk removed") {
		t.Fatalf("removed disk was not logged:\n%s", lb.String())
	}
}

func TestUnknownClient(t *testing.T) {
	_, dir, _, ca, srv := newLager(t)
	insertDisk(t, dir, "EC-BACKUP-1")
	if code := do(t, client(t, ca, "angripare"), http.MethodGet, srv.URL+"/v1/status", ""); code != http.StatusForbidden {
		t.Fatalf("unknown client: %d", code)
	}
	other, _ := pki.NewCA("annan")
	c := client(t, other, "vard1")
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = ca.Pool()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/status", nil)
	if res, err := c.Do(req); err == nil {
		_ = res.Body.Close()
		t.Fatal("certificate from the wrong CA was accepted")
	}
}

func TestStatus(t *testing.T) {
	_, dir, _, ca, srv := newLager(t)
	insertDisk(t, dir, "EC-BACKUP-3")
	res, err := client(t, ca, "dirigent").Get(srv.URL + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var st Status
	if err := json.NewDecoder(res.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Disk != "EC-BACKUP-3" || st.Since.IsZero() {
		t.Fatalf("status: %+v", st)
	}
}
