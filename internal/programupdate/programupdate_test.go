package programupdate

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

// script is the script the image uses.
var script, _ = filepath.Abs("../../image/mkosi.extra/usr/lib/emergencycompany/installera-program")

// programs is a tar.zst like bin/ after an image build.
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

	if m, err := Download(ctx, c, "v2026.12.21", dir, nil); err != nil || m != nil {
		t.Fatalf("the same version should not be fetched: %v %v", m, err)
	}
	var done, size int64 = -1, 0
	m, err := Download(ctx, c, "v2026.12.14", dir, func(_ *release.Manifest, d, s int64) {
		if d < done || d > s {
			t.Errorf("%d of %d bytes after %d", d, s, done)
		}
		done, size = d, s
	})
	if done != size || size == 0 {
		t.Errorf("fetched %d of %d bytes", done, size)
	}
	if err != nil || m == nil || m.Version != "v2026.12.21" {
		t.Fatalf("fetch: %+v %v", m, err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Another key is not accepted.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := b.Verify(base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey))); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("wrong key: %v", err)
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
		t.Error("cccp-server should only be in the root directory")
	}
	if _, err := os.Stat(filepath.Join(root, "usr/lib/emergencycompany/rootfs/windows/wimboot")); !os.IsNotExist(err) {
		t.Error("wimboot should not be handed out to the clients")
	}

	// The same release again is not newer.
	in.Current = "v2026.12.21"
	if _, err := in.Install(ctx, b); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("installed the same version again: %v", err)
	}
	// Changed programs are not accepted.
	in.Current = "v2026.12.14"
	_ = os.WriteFile(b.Programs, append(prog, 0), 0o600)
	if _, err := in.Install(ctx, b); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("changed programs: %v", err)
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
		t.Fatal("a path outside the directory was accepted")
	}
}

// kernelScript is the script the image uses for the kernel.
var kernelScript, _ = filepath.Abs("../../image/mkosi.extra/usr/lib/emergencycompany/installera-karna")

// kernelRelease is a signed release with the programs and the kernel kver.
func kernelRelease(t *testing.T, version, kver string, priv ed25519.PrivateKey) (signed, string) {
	t.Helper()
	prog := programs(t, map[string]string{"vardagent": "v"})
	kern := programs(t, map[string]string{
		KernelVersionFile:                        kver + "\n",
		"uki.efi":                                "UKI " + kver,
		"modules/" + kver + "/modules.dep":       "dep",
		"modules/" + kver + "/kernel/a/b.ko.zst": "ko",
	})
	sp, sk := sha256.Sum256(prog), sha256.Sum256(kern)
	m := release.Manifest{Version: version, Built: time.Now().UTC(), Files: []release.File{
		{Name: Artifact, Size: int64(len(prog)), SHA256: hex.EncodeToString(sp[:])},
		{Name: KernelArtifact, Size: int64(len(kern)), SHA256: hex.EncodeToString(sk[:])},
	}}
	b, _ := json.Marshal(m)
	p := filepath.Join(t.TempDir(), KernelArtifact)
	if err := os.WriteFile(p, kern, 0o600); err != nil {
		t.Fatal(err)
	}
	return signed{manifest: b, signature: release.Sign(priv, b), programs: prog,
		key: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}, p
}

func TestInstallKernel(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ctx := context.Background()
	root, esp := t.TempDir(), t.TempDir()
	t.Setenv("EC_ESP", esp)
	linux := filepath.Join(esp, "EFI/Linux")
	write := func(p, body string) {
		t.Helper()
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	running := func(kver string) { write(filepath.Join(root, "proc/sys/kernel/osrelease"), kver+"\n") }
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(esp, rel))
		if strings.HasPrefix(rel, "/") {
			_, err = os.Stat(filepath.Join(root, rel))
		}
		return err == nil
	}
	// The machine runs the kernel from the USB stick.
	const usb, k1, k2, k3 = "6.8.0-90-generic", "6.8.0-94-generic", "6.8.0-98-generic", "6.8.0-99-generic"
	running(usb)
	write(filepath.Join(linux, "ubuntu-"+usb+".efi"), "UKI usb")
	write(filepath.Join(root, "usr/lib/modules", usb, "modules.dep"), "dep")
	in := &Installer{Current: "v2026.12.21", KernelScript: kernelScript, Root: root, TempDir: t.TempDir()}

	install := func(version, kver string) (string, error) {
		rel, p := kernelRelease(t, version, kver, priv)
		in.Key = rel.key
		return in.InstallKernel(ctx, rel.manifest, rel.signature, p)
	}
	if _, err := install("v2026.12.14", k1); !errors.Is(err, ErrOlder) {
		t.Fatalf("an older release: %v", err)
	}
	got, err := install("v2026.12.21", k1)
	if err != nil || got != k1 {
		t.Fatalf("installera %s: %q %v", k1, got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(linux, "ubuntu-"+k1+"+3.efi")); string(b) != "UKI "+k1 {
		t.Fatalf("the UKI with boot counting: %q", b)
	}
	for _, p := range []string{"/usr/lib/modules/" + k1 + "/kernel/a/b.ko.zst", "/usr/lib/modules/" + k1 + "/.ec-karna", "/run/reboot-required", "EFI/Linux/ubuntu-" + usb + ".efi"} {
		if !exists(p) {
			t.Errorf("%s is missing", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, "run/reboot-required.pkgs")); string(b) != "linux-ec-karna-"+k1+"\n" {
		t.Errorf("reboot-required.pkgs: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "var/lib/emergencycompany/karna")); string(b) != k1+"\n" {
		t.Errorf("installed kernel: %q", b)
	}
	// The same kernel again changes nothing.
	if _, err := install("v2026.12.21", k1); err != nil {
		t.Fatalf("the same kernel again: %v", err)
	}

	// The machine restarts with the new kernel and systemd-bless-boot removes
	// the counter. The next kernel is put next to it; the USB stick's remains.
	_ = os.Remove(filepath.Join(root, "run/reboot-required"))
	_ = os.Rename(filepath.Join(linux, "ubuntu-"+k1+"+3.efi"), filepath.Join(linux, "ubuntu-"+k1+".efi"))
	running(k1)
	if _, err := install("v2026.12.28", k2); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"EFI/Linux/ubuntu-" + usb + ".efi", "EFI/Linux/ubuntu-" + k1 + ".efi", "EFI/Linux/ubuntu-" + k2 + "+3.efi"} {
		if !exists(p) {
			t.Errorf("%s is missing", p)
		}
	}

	// k2 did not start (+0): it is not installed again.
	_ = os.Rename(filepath.Join(linux, "ubuntu-"+k2+"+3.efi"), filepath.Join(linux, "ubuntu-"+k2+"+0-3.efi"))
	if _, err := install("v2026.12.28", k2); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("a kernel that did not start was installed again: %v", err)
	}
	// The next release removes k2, but keeps k1 that runs and the USB stick's.
	if _, err := install("v2027.01.04", k3); err != nil {
		t.Fatal(err)
	}
	if exists("EFI/Linux/ubuntu-"+k2+"+0-3.efi") || exists("/usr/lib/modules/"+k2) {
		t.Error("k2 was not removed")
	}
	for _, p := range []string{"EFI/Linux/ubuntu-" + usb + ".efi", "EFI/Linux/ubuntu-" + k1 + ".efi", "EFI/Linux/ubuntu-" + k3 + "+3.efi", "/usr/lib/modules/" + usb, "/usr/lib/modules/" + k1} {
		if !exists(p) {
			t.Errorf("%s is missing", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, "run/reboot-required.pkgs")); strings.Count(string(b), "linux-ec-karna-") != 3 {
		t.Errorf("reboot-required.pkgs: %q", b)
	}

	// The kernel in the artifact is read without unpacking it.
	_, p := kernelRelease(t, "v2027.01.04", k3, priv)
	if v, err := KernelVersion(p); err != nil || v != k3 {
		t.Fatalf("KernelVersion: %q %v", v, err)
	}
}

func TestDownloadKernel(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	rel, kp := kernelRelease(t, "v2026.12.21", "6.8.0-94-generic", priv)
	kern, _ := os.ReadFile(kp)
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/download/manifest.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.manifest) })
	mux.HandleFunc("/latest/download/manifest.json.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.signature) })
	mux.HandleFunc("/download/v2026.12.21/"+Artifact, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rel.programs) })
	mux.HandleFunc("/download/v2026.12.21/"+KernelArtifact, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(kern) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "hamtat")
	if _, err := Download(context.Background(), &release.Client{BaseURL: srv.URL, Key: rel.key}, "v2026.12.14", dir, nil); err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil || b.Kernel == "" {
		t.Fatalf("the kernel was not fetched: %+v %v", b, err)
	}
	if _, err := b.Verify(rel.key); err != nil {
		t.Fatal(err)
	}
	// Without the kernel the fetched release does not match.
	_ = os.Remove(b.Kernel)
	b, _ = Load(dir)
	if _, err := b.Verify(rel.key); err == nil {
		t.Fatal("a release without its kernel was accepted")
	}
}
