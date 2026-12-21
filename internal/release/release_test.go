package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v2026.12.21", "v2026.12.20", true},
		{"v2026.12.20", "v2026.12.21", false},
		{"v2026.12.20.2", "v2026.12.20", true},
		{"v2026.12.20", "v2026.12.20", false},
		{"v2027.01.02", "v2026.12.31.9", true},
		{"v2026.12.20", "dev", true},
		{"v2026.12.20", "abc1234", true},
		{"v2026.12.20", "v2026.12.20-3-gabcdef", false},
		{"v2026.12.21", "v2026.12.20-3-gabcdef-dirty", true},
		{"dev", "v2026.12.20", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, vill ha %v", c.a, c.b, got, c.want)
		}
	}
}

// testRelease builds a release in a directory and serves it as GitHub does.
type testRelease struct {
	dir  string
	raw  []byte
	pub  string
	priv ed25519.PrivateKey
	srv  *httptest.Server
}

func newTestRelease(t *testing.T, version string) *testRelease {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := &testRelease{dir: t.TempDir(), pub: base64.StdEncoding.EncodeToString(pub), priv: priv}
	tr.raw = bytes.Repeat([]byte("EmergencyCompany-image "), 50000)
	raw := filepath.Join(tr.dir, "emergencycompany.raw")
	write(t, raw, tr.raw)
	var z bytes.Buffer
	enc, _ := zstd.NewWriter(&z)
	_, _ = enc.Write(tr.raw)
	_ = enc.Close()
	half := z.Len() / 2
	p0 := filepath.Join(tr.dir, "emergencycompany.raw.zst.00")
	p1 := filepath.Join(tr.dir, "emergencycompany.raw.zst.01")
	write(t, p0, z.Bytes()[:half])
	write(t, p1, z.Bytes()[half:])
	prog := filepath.Join(tr.dir, "ec-program-linux-amd64.tar.zst")
	write(t, prog, []byte("program"))
	m, err := BuildManifest(version, "abc", time.Now(), raw, []string{p0, p1}, []string{prog})
	if err != nil {
		t.Fatal(err)
	}
	tr.writeManifest(t, m)
	tr.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var name string
		switch {
		case strings.HasPrefix(r.URL.Path, "/latest/download/"):
			name = strings.TrimPrefix(r.URL.Path, "/latest/download/")
		case strings.HasPrefix(r.URL.Path, "/download/"+version+"/"):
			name = strings.TrimPrefix(r.URL.Path, "/download/"+version+"/")
		default:
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(tr.dir, name))
	}))
	t.Cleanup(tr.srv.Close)
	return tr
}

func (tr *testRelease) writeManifest(t *testing.T, m *Manifest) {
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(tr.dir, ManifestName), b)
	write(t, filepath.Join(tr.dir, SignatureName), Sign(tr.priv, b))
}

func (tr *testRelease) client() *Client {
	return &Client{BaseURL: tr.srv.URL, Key: tr.pub}
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLatestAndImage(t *testing.T) {
	tr := newTestRelease(t, "v2026.12.21")
	ctx := context.Background()
	m, err := tr.client().Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v2026.12.21" || !m.HasImage() || len(m.Image.Parts) != 2 {
		t.Fatalf("unexpected version file: %+v", m)
	}
	r, err := tr.client().OpenImage(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, tr.raw) {
		t.Fatal("the image came out wrong")
	}
	var prog bytes.Buffer
	if err := tr.client().Fetch(ctx, m, "ec-program-linux-amd64.tar.zst", &prog); err != nil || prog.String() != "program" {
		t.Fatalf("Fetch: %v %q", err, prog.String())
	}
	if err := tr.client().Fetch(ctx, m, "does-not-exist", io.Discard); err == nil {
		t.Fatal("Fetch of an unknown file went through")
	}
}

func TestWrongKey(t *testing.T) {
	tr := newTestRelease(t, "v2026.12.21")
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	c := tr.client()
	c.Key = base64.StdEncoding.EncodeToString(other)
	if _, err := c.Latest(context.Background()); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key gave %v", err)
	}
	c.Key = ""
	if PublicKey == "" {
		if _, err := c.Latest(context.Background()); !errors.Is(err, ErrNoKey) {
			t.Fatalf("no key gave %v", err)
		}
	}
}

func TestTamperedManifest(t *testing.T) {
	tr := newTestRelease(t, "v2026.12.21")
	path := filepath.Join(tr.dir, ManifestName)
	b, _ := os.ReadFile(path)
	write(t, path, bytes.Replace(b, []byte(`"abc"`), []byte(`"abd"`), 1))
	if _, err := tr.client().Latest(context.Background()); !errors.Is(err, ErrSignature) {
		t.Fatalf("changed version file gave %v", err)
	}
}

func TestTamperedPart(t *testing.T) {
	tr := newTestRelease(t, "v2026.12.21")
	ctx := context.Background()
	m, err := tr.client().Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tr.dir, "emergencycompany.raw.zst.01")
	b, _ := os.ReadFile(path)
	b[len(b)/2] ^= 0xff
	write(t, path, b)
	r, err := tr.client().OpenImage(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := io.ReadAll(r); err == nil {
		t.Fatal("changed part went through")
	}
}

func TestTamperedImageHash(t *testing.T) {
	// The parts match but the image's checksum in the signed version file
	// does not: the error should come at the end, not as io.EOF.
	tr := newTestRelease(t, "v2026.12.21")
	ctx := context.Background()
	m, err := tr.client().Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.Image.SHA256 = strings.Repeat("0", 64)
	tr.writeManifest(t, m)
	m, err = tr.client().Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tr.client().OpenImage(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	buf := make([]byte, m.Image.Size)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(); err == nil {
		t.Fatal("wrong checksum for the image went through")
	}
}

func TestValidateRejectsPaths(t *testing.T) {
	m := &Manifest{Version: "v2026.12.21", Files: []File{{Name: "../x", SHA256: strings.Repeat("a", 64)}}}
	if m.Validate() == nil {
		t.Fatal("path in file name went through")
	}
	m = &Manifest{Version: "v2026.12.21/../x"}
	if m.Validate() == nil {
		t.Fatal("path in version went through")
	}
}

func TestParsePrivateKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, s := range []string{
		base64.StdEncoding.EncodeToString(priv.Seed()),
		base64.StdEncoding.EncodeToString(priv),
	} {
		k, err := ParsePrivateKey(s + "\n")
		if err != nil || !k.Equal(priv) {
			t.Fatalf("ParsePrivateKey: %v", err)
		}
	}
}
