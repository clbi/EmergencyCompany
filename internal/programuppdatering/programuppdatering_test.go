package programuppdatering

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/clbi/emergencycompany/internal/release"
)

// script är skriptet som imagen använder.
var script, _ = filepath.Abs("../../image/mkosi.extra/usr/lib/emergencycompany/installera-program")

// programs är en tar.zst som bin/ efter ett imagebygge.
func programs(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	var zb bytes.Buffer
	zw, _ := zstd.NewWriter(&zb)
	_, _ = zw.Write(tb.Bytes())
	_ = zw.Close()
	return zb.Bytes()
}

type signed struct {
	key       string
	manifest  []byte
	signature []byte
	programs  []byte
}

func sign(t *testing.T, version string, prog []byte, priv ed25519.PrivateKey) signed {
	t.Helper()
	sum := sha256.Sum256(prog)
	m := release.Manifest{Version: version, Built: time.Now().UTC(), Files: []release.File{{Name: Artifact, Size: int64(len(prog)), SHA256: hex.EncodeToString(sum[:])}}}
	b, _ := json.Marshal(m)
	return signed{manifest: b, signature: release.Sign(priv, b), programs: prog,
		key: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}
}

func TestDownloadAndInstall(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pub
	prog := programs(t, map[string]string{
		"dirigent": "dirigent v2", "vardagent": "vardagent v2", "ec-svc": "ec-svc v2", "restic": "restic",
		"cccp-server": "cccp-server", "cccp/wincompliance-tool.zip": "zip",
		"windows/ec-klient.exe": "klient.exe v2", "windows/wimboot": "wimboot",
		"klienter/ec-klient-linux-amd64": "klient v2",
	})
	rel := sign(t, "v2026.12.21", prog, priv)
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/download/manifest.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.manifest) })
	mux.HandleFunc("/latest/download/manifest.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.signature) })
	mux.HandleFunc("/download/v2026.12.21/"+Artifact, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.programs) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &release.Client{BaseURL: srv.URL, Key: rel.key}
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "hamtat")

	if m, err := Download(ctx, c, "v2026.12.21", dir); err != nil || m != nil {
		t.Fatalf("samma version ska inte hämtas: %v %v", m, err)
	}
	m, err := Download(ctx, c, "v2026.12.14", dir)
	if err != nil || m == nil || m.Version != "v2026.12.21" {
		t.Fatalf("hämta: %+v %v", m, err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	// En annan nyckel godtas inte.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := b.Verify(base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey))); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("fel nyckel: %v", err)
	}

	root := t.TempDir()
	bin := filepath.Join(root, "usr/local/bin")
	_ = os.MkdirAll(bin, 0o755)
	_ = os.WriteFile(filepath.Join(bin, "vardagent"), []byte("vardagent v1"), 0o755)
	in := &Installer{Current: "v2026.12.14", Key: rel.key, Script: script, Root: root, TempDir: t.TempDir()}
	if _, err := in.Install(ctx, b); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"usr/local/bin/vardagent":                                        "vardagent v2",
		"usr/local/bin/vardagent.forra":                                  "vardagent v1",
		"usr/local/bin/dirigent":                                         "dirigent v2",
		"usr/lib/emergencycompany/rootfs/ec-svc":                         "ec-svc v2",
		"usr/lib/emergencycompany/rootfs/restic":                         "restic",
		"usr/lib/emergencycompany/rootfs/cccp-server":                    "cccp-server",
		"usr/lib/emergencycompany/cccp/wincompliance-tool.zip":           "zip",
		"usr/lib/emergencycompany/rootfs/windows/ec-klient.exe":          "klient.exe v2",
		"usr/lib/emergencycompany/wimboot":                               "wimboot",
		"usr/lib/emergencycompany/rootfs/klienter/ec-klient-linux-amd64": "klient v2",
	} {
		got, err := os.ReadFile(filepath.Join(root, p))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v, vill ha %q", p, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "usr/local/bin/cccp-server")); !os.IsNotExist(err) {
		t.Error("cccp-server ska bara finnas i rotkatalogen")
	}
	if _, err := os.Stat(filepath.Join(root, "usr/lib/emergencycompany/rootfs/windows/wimboot")); !os.IsNotExist(err) {
		t.Error("wimboot ska inte delas ut till klienterna")
	}

	// Samma release igen är inte nyare.
	in.Current = "v2026.12.21"
	if _, err := in.Install(ctx, b); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("installerade samma version igen: %v", err)
	}
	// Ändrade program godtas inte.
	in.Current = "v2026.12.14"
	_ = os.WriteFile(b.Programs, append(prog, 0), 0o600)
	if _, err := in.Install(ctx, b); err == nil || !strings.Contains(err.Error(), "stämmer inte") {
		t.Fatalf("ändrade program: %v", err)
	}
}

func TestExtractRejectsEscapes(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	_ = tw.WriteHeader(&tar.Header{Name: "../utanfor", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	var zb bytes.Buffer
	zw, _ := zstd.NewWriter(&zb)
	_, _ = zw.Write(tb.Bytes())
	_ = zw.Close()
	f := filepath.Join(t.TempDir(), "p.tar.zst")
	_ = os.WriteFile(f, zb.Bytes(), 0o600)
	dir := t.TempDir()
	if err := extract(f, dir); err == nil {
		t.Fatal("en sökväg utanför katalogen godtogs")
	}
}
