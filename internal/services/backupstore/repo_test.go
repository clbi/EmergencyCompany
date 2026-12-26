package backupstore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

// newRepo is a store with a disk and an empty repository, called without TLS.
func newRepo(t *testing.T) (dir string, call func(method, path, body string, header ...string) *httptest.ResponseRecorder) {
	t.Helper()
	disk := t.TempDir()
	insertDisk(t, disk, "EC-BACKUP-1")
	l := New(disk, nil, nil)
	call = func(method, path, body string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		l.repo.ServeHTTP(w, r)
		return w
	}
	if w := call("POST", "/foretag/?create=true", ""); w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	return filepath.Join(disk, RepoName), call
}

func uploads(t *testing.T, dir string) int {
	t.Helper()
	e, err := os.ReadDir(filepath.Join(dir, uploadDir))
	if err != nil {
		t.Fatal(err)
	}
	return len(e)
}

func TestRepositoryFiles(t *testing.T) {
	dir, call := newRepo(t)
	for _, kind := range fileTypes {
		path := "/foretag/" + kind + "/"
		if w := call("GET", path, ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
			t.Fatalf("empty %s: %d %s", kind, w.Code, w.Body)
		}
		if w := call("GET", path+blobID, ""); w.Code != http.StatusNotFound {
			t.Fatalf("missing %s: %d", kind, w.Code)
		}
		if w := call("POST", path+blobID, "foo"); w.Code != 200 {
			t.Fatalf("add %s: %d %s", kind, w.Code, w.Body)
		}
		w := call("GET", path, "")
		if want := `[{"name":"` + blobID + `","size":3}]`; strings.TrimSpace(w.Body.String()) != want || w.Header().Get("Content-Type") != listType {
			t.Fatalf("list %s: %s %v", kind, w.Body, w.Header())
		}
		if w := call("GET", path+blobID, ""); w.Body.String() != "foo" {
			t.Fatalf("get %s: %q", kind, w.Body)
		}
		if w := call("HEAD", path+blobID, ""); w.Code != 200 || w.Header().Get("Content-Length") != "3" || w.Body.Len() != 0 {
			t.Fatalf("head %s: %d %v", kind, w.Code, w.Header())
		}
		if w := call("GET", path+blobID, "", "Range", "bytes=1-1"); w.Code != http.StatusPartialContent || w.Body.String() != "o" {
			t.Fatalf("range %s: %d %q", kind, w.Code, w.Body)
		}
		if w := call("POST", path+blobID, "foo"); w.Code != http.StatusForbidden {
			t.Fatalf("overwrite %s: %d", kind, w.Code)
		}
		// Only locks can be removed, and removing one twice is no error.
		want := http.StatusForbidden
		if kind == "locks" {
			want = http.StatusOK
		}
		for range 2 {
			if w := call("DELETE", path+blobID, ""); w.Code != want {
				t.Fatalf("delete %s: %d, want %d", kind, w.Code, want)
			}
		}
	}
	if n := uploads(t, dir); n != 0 {
		t.Fatalf("%d uploads left", n)
	}
}

func TestRepositoryConfig(t *testing.T) {
	_, call := newRepo(t)
	if w := call("HEAD", "/foretag/config", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing: %d", w.Code)
	}
	if w := call("POST", "/foretag/config", strings.Repeat("x", maxConfig+1)); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", w.Code)
	}
	if w := call("POST", "/foretag/config", "settings"); w.Code != 200 {
		t.Fatalf("save: %d", w.Code)
	}
	if w := call("POST", "/foretag/config", "others"); w.Code != http.StatusForbidden {
		t.Fatalf("overwrite: %d", w.Code)
	}
	if w := call("DELETE", "/foretag/config", ""); w.Code != http.StatusForbidden {
		t.Fatalf("delete: %d", w.Code)
	}
	if w := call("GET", "/foretag/config", ""); w.Body.String() != "settings" {
		t.Fatalf("get: %q", w.Body)
	}
}

func TestRepositoryRefuses(t *testing.T) {
	dir, call := newRepo(t)
	if w := call("POST", "/foretag/data/"+blobID, "bar"); w.Code != http.StatusBadRequest {
		t.Fatalf("contents that do not match: %d", w.Code)
	}
	if n := uploads(t, dir); n != 0 {
		t.Fatalf("%d uploads left", n)
	}
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/", 404},
		{"GET", "/" + MarkerFile, 404},
		{"POST", "/other/?create=true", 404},
		{"GET", "/foretag/tmp/", 404},
		{"GET", "/foretag/data/../config", 404},
		{"GET", "/foretag/data/../../" + MarkerFile, 404},
		{"GET", "/foretag/data/" + strings.ToUpper(blobID), 404},
		{"GET", "/foretag/data/" + blobID + "/", 404},
		{"GET", "/foretag/data/" + blobID + "\n", 404},
		{"POST", "/foretag/data/" + blobID[:63], 404},
		{"POST", "/foretag/", 400},
		{"DELETE", "/foretag/", 405},
		{"DELETE", "/foretag/data/", 405},
		{"PUT", "/foretag/data/" + blobID, 405},
	} {
		r := httptest.NewRequest(c.method, "/", nil)
		r.URL.Path = c.path
		w := httptest.NewRecorder()
		(&repository{dir: dir}).ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s %q: %d, want %d", c.method, c.path, w.Code, c.code)
		}
	}
	if w := call("GET", "/foretag/data/", ""); strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("something was saved: %s", w.Body)
	}
	// Without a repository nothing is created by an upload.
	empty := filepath.Join(t.TempDir(), RepoName)
	w := httptest.NewRecorder()
	(&repository{dir: empty}).ServeHTTP(w, httptest.NewRequest("POST", "/foretag/data/"+blobID, strings.NewReader("foo")))
	if _, err := os.Stat(empty); w.Code != http.StatusNotFound || err == nil {
		t.Fatalf("no repository: %d, %v", w.Code, err)
	}
}

// Of several that send the same file, one is told that it was saved, and a
// config is never replaced.
func TestRepositoryAtTheSameTime(t *testing.T) {
	dir, call := newRepo(t)
	for _, path := range []string{"data/" + blobID, "config"} {
		var wg sync.WaitGroup
		codes := make([]int, 20)
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = call("POST", "/foretag/"+path, "foo").Code
			}()
		}
		wg.Wait()
		ok := 0
		for _, c := range codes {
			switch c {
			case http.StatusOK:
				ok++
			case http.StatusForbidden:
			default:
				t.Errorf("%s: %d", path, c)
			}
		}
		if ok != 1 {
			t.Errorf("%s was saved %d times", path, ok)
		}
	}
	if n := uploads(t, dir); n != 0 {
		t.Fatalf("%d uploads left", n)
	}
}

// A connection that breaks leaves no file, and the file can be sent again.
func TestRepositoryBrokenUpload(t *testing.T) {
	dir, call := newRepo(t)
	srv := httptest.NewServer(&repository{dir: dir, log: New("", nil, nil).log})
	defer srv.Close()
	for _, path := range []string{"data/" + blobID, "config"} {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "POST /foretag/"+path+" HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nfo")
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		if w := call("HEAD", "/foretag/"+path, ""); w.Code != http.StatusNotFound {
			t.Fatalf("half of %s: %d", path, w.Code)
		}
		if w := call("POST", "/foretag/"+path, "foo"); w.Code != 200 {
			t.Fatalf("%s again: %d", path, w.Code)
		}
	}
	if n := uploads(t, dir); n != 0 {
		t.Fatalf("%d uploads left", n)
	}
}

func TestRemoveStale(t *testing.T) {
	dir, _ := newRepo(t)
	tmp := filepath.Join(dir, uploadDir)
	_ = os.Mkdir(tmp, 0o700)
	now := time.Now()
	for name, age := range map[string]time.Duration{"upload-old": 25 * time.Hour, "upload-new": time.Hour} {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, now.Add(-age), now.Add(-age))
	}
	(&repository{dir: dir}).removeStale(now)
	if e, _ := os.ReadDir(tmp); len(e) != 1 || e[0].Name() != "upload-new" {
		t.Fatalf("left: %v", e)
	}
}

// TestResticThroughTheStore uses real restic over TLS with a client certificate
// against a repository that restic made on the disk itself, as when the
// conductor prepares a disk.
func TestResticThroughTheStore(t *testing.T) {
	bin := resticBin(t)
	_, disk, lb, ca, srv := newLager(t)
	insertDisk(t, disk, "EC-BACKUP-1")
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pw := write("pw", []byte("hemligt\n"))
	caPEM := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	crt, key, err := clientPEM(ca, "vard1")
	if err != nil {
		t.Fatal(err)
	}
	cert := write("client.pem", append(crt, key...))
	local := filepath.Join(disk, RepoName)
	run(t, bin, pw, "-r", local, "init")

	remote := func(args ...string) ([]byte, error) {
		cmd := exec.Command(bin, append([]string{"--no-cache", "-r", "rest:" + srv.URL + "/" + RepoName + "/", "--cacert", caPEM, "--tls-client-cert", cert}, args...)...)
		cmd.Env = append(os.Environ(), "RESTIC_PASSWORD_FILE="+pw)
		return cmd.CombinedOutput()
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := remote(args...); err != nil {
			t.Fatalf("restic %v: %v\n%s", args, err, out)
		}
	}
	// 40 MB that cannot be compressed gives several packs, sent at the same time.
	big := make([]byte, 40<<20)
	_, _ = rand.Read(big)
	data := filepath.Dir(write("data/big", big))
	write("data/small", []byte("anna"))
	must("backup", "--tag", "arbetslast:ldap", data)
	write("data/small", []byte("anna,bertil"))
	must("backup", "--tag", "arbetslast:ldap", data)
	must("check", "--read-data")
	out := filepath.Join(dir, "out")
	must("restore", "latest", "--target", out)
	if b, err := os.ReadFile(filepath.Join(out, data, "big")); err != nil || !bytes.Equal(b, big) {
		t.Fatalf("restored: %d bytes, %v", len(b), err)
	}

	// A host cannot remove a backup, even with the password.
	if msg, err := remote("forget", "--keep-last", "1", "--prune"); err == nil {
		t.Fatalf("forget was allowed:\n%s", msg)
	}
	if !strings.Contains(lb.String(), "denied deletion of backup") {
		t.Fatalf("not logged:\n%s", lb.String())
	}
	var snaps []json.RawMessage
	if err := json.Unmarshal(run(t, bin, pw, "-r", local, "snapshots", "--json"), &snaps); err != nil || len(snaps) != 2 {
		t.Fatalf("%d backups (%v)", len(snaps), err)
	}
	run(t, bin, pw, "-r", local, "check", "--read-data")

	// Every file on the disk has the contents its name says.
	for _, kind := range []string{"data", "index", "keys", "snapshots"} {
		_ = filepath.Walk(filepath.Join(local, kind), func(p string, fi os.FileInfo, err error) error {
			if err != nil || !fi.Mode().IsRegular() {
				return err
			}
			b, _ := os.ReadFile(p)
			if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != fi.Name() {
				t.Errorf("%s has other contents", p)
			}
			return nil
		})
	}
}

func clientPEM(ca *pki.CA, cn string) (crt, key []byte, err error) {
	c, err := ca.IssueKeyPair(cn, pki.Client, nil, time.Hour)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
