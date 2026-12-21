// Package programuppdatering uppdaterar våra program (dirigent, vardagent,
// ec-svc, ec-klient med flera) på en installerad dirigent eller värd från en
// signerad release (ADR 0021). Dirigenten hämtar releasen; varje maskin
// kontrollerar signaturen själv innan den installerar.
package programuppdatering

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/clbi/emergencycompany/internal/release"
)

// Artifact är programmen i releasen: hela bin/ från imagebygget.
const Artifact = "ec-program-linux-amd64.tar.zst"

// KernelArtifact är kärnan i releasen (issue #146): UKI:n från imagebygget,
// kärnmodulerna och filen KernelVersionFile med kärnans version. Äldre
// releaser har ingen.
const KernelArtifact = "ec-karna-linux-amd64.tar.zst"

// KernelVersionFile är filen i KernelArtifact med kärnans version (uname -r).
const KernelVersionFile = "karnversion"

// DefaultScript lägger programmen på plats (image/mkosi.extra).
const DefaultScript = "/usr/lib/emergencycompany/installera-program"

// DefaultKernelScript lägger kärnan på plats (image/mkosi.extra).
const DefaultKernelScript = "/usr/lib/emergencycompany/installera-karna"

// Bundle är en hämtad release: den signerade versionsfilen, programmen och
// kärnan.
type Bundle struct {
	Manifest  []byte
	Signature []byte
	// Programs är sökvägen till Artifact.
	Programs string
	// Kernel är sökvägen till KernelArtifact, tom om releasen inte har
	// någon kärna.
	Kernel string
}

// Bundle-filer i en katalog.
const (
	manifestFile  = release.ManifestName
	signatureFile = release.SignatureName
)

// Verify kontrollerar signaturen med key (base64; tom betyder
// release.PublicKey) och att programmen stämmer med versionsfilen.
func (b Bundle) Verify(key string) (*release.Manifest, error) {
	if key == "" {
		key = release.PublicKey
	}
	k, err := release.ParseKey(key)
	if err != nil {
		return nil, err
	}
	m, err := release.Verify(k, b.Manifest, b.Signature)
	if err != nil {
		return nil, err
	}
	if err := checkFile(m, Artifact, b.Programs, "programmen"); err != nil {
		return nil, err
	}
	if _, ok := m.File(KernelArtifact); ok && b.Kernel == "" {
		return nil, fmt.Errorf("kärnan i %s saknas", m.Version)
	}
	if b.Kernel != "" {
		if err := checkFile(m, KernelArtifact, b.Kernel, "kärnan"); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// checkFile kontrollerar att filen path är artefakten name i m.
func checkFile(m *release.Manifest, name, path, what string) error {
	f, ok := m.File(name)
	if !ok {
		return fmt.Errorf("releasen %s har inte %s", m.Version, what)
	}
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, fh)
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("%s stämmer inte med versionsfilen för %s", what, m.Version)
	}
	return nil
}

// Load läser en hämtad release ur dir.
func Load(dir string) (Bundle, error) {
	man, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return Bundle{}, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, signatureFile))
	if err != nil {
		return Bundle{}, err
	}
	p := filepath.Join(dir, Artifact)
	if _, err := os.Stat(p); err != nil {
		return Bundle{}, err
	}
	b := Bundle{Manifest: man, Signature: sig, Programs: p}
	if k := filepath.Join(dir, KernelArtifact); fileExists(k) {
		b.Kernel = k
	}
	return b, nil
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// Download hämtar den senaste releasen till dir om den är nyare än current.
// Den ger nil om det inte finns någon nyare. Utan releasenyckel i bygget
// ger den release.ErrNoKey.
func Download(ctx context.Context, c *release.Client, current, dir string) (*release.Manifest, error) {
	key := c.Key
	if key == "" {
		key = release.PublicKey
	}
	if key == "" {
		return nil, release.ErrNoKey
	}
	base := c.BaseURL
	if base == "" {
		base = release.DefaultBaseURL
	}
	base = strings.TrimRight(base, "/") + "/latest/download/"
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	man, err := get(ctx, hc, base+manifestFile, 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := get(ctx, hc, base+signatureFile, 1<<10)
	if err != nil {
		return nil, err
	}
	k, err := release.ParseKey(key)
	if err != nil {
		return nil, err
	}
	m, err := release.Verify(k, man, sig)
	if err != nil {
		return nil, err
	}
	if !release.Newer(m.Version, current) {
		return nil, nil
	}
	if _, ok := m.File(Artifact); !ok {
		return nil, fmt.Errorf("releasen %s har inga program", m.Version)
	}
	// Redan hämtad?
	if b, err := Load(dir); err == nil {
		if have, err := b.Verify(key); err == nil && have.Version == m.Version {
			return have, nil
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	names := []string{Artifact}
	if _, ok := m.File(KernelArtifact); ok {
		names = append(names, KernelArtifact)
	}
	for _, name := range names {
		tmp := filepath.Join(dir, name+".ny")
		f, err := os.Create(tmp)
		if err != nil {
			return nil, err
		}
		err = c.Fetch(ctx, m, name, f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("hämta %s i %s: %w", name, m.Version, err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, manifestFile), man, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, signatureFile), sig, 0o600); err != nil {
		return nil, err
	}
	return m, nil
}

func get(ctx context.Context, hc *http.Client, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hämta %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s är för stor", url)
	}
	return b, nil
}

// Installer installerar en hämtad release på den här maskinen.
type Installer struct {
	// Current är maskinens version; bara nyare releaser installeras.
	Current string
	// Key är releasenyckeln (base64); tom betyder release.PublicKey.
	Key string
	// Script lägger programmen på plats; tom betyder DefaultScript.
	Script string
	// KernelScript lägger kärnan på plats; tom betyder DefaultKernelScript.
	KernelScript string
	// Root skickas till skriptet; tom betyder /.
	Root string
	// TempDir är var programmen packas upp; tom betyder os.TempDir.
	TempDir string
}

// ErrNotNewer betyder att releasen inte är nyare än maskinens version.
var ErrNotNewer = errors.New("releasen är inte nyare än den installerade versionen")

// Install kontrollerar b och lägger programmen på plats. Den som anropar
// startar sedan om sig själv.
func (i *Installer) Install(ctx context.Context, b Bundle) (*release.Manifest, error) {
	m, err := b.Verify(i.Key)
	if err != nil {
		return nil, err
	}
	if !release.Newer(m.Version, i.Current) {
		return m, ErrNotNewer
	}
	dir, err := os.MkdirTemp(i.TempDir, "ec-program-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := extract(b.Programs, dir); err != nil {
		return nil, fmt.Errorf("packa upp programmen: %w", err)
	}
	script := i.Script
	if script == "" {
		script = DefaultScript
	}
	args := []string{dir}
	if i.Root != "" {
		args = append(args, i.Root)
	}
	if out, err := exec.CommandContext(ctx, script, args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%s: %v: %s", filepath.Base(script), err, strings.TrimSpace(string(out)))
	}
	return m, nil
}

// ErrOlder betyder att releasen är äldre än maskinens program, så att en
// gammal kärna inte kan installeras med en gammal signerad release.
var ErrOlder = errors.New("releasen är äldre än den installerade versionen")

// InstallKernel kontrollerar kärnan i en signerad release och lägger den
// på plats med KernelScript (DefaultKernelScript om tomt): UKI:n på ESP med
// boot counting och modulerna under /usr/lib/modules. Maskinen startar om
// med den i underhållsfönstret. Releasen får vara samma version som
// maskinens program, eftersom programmen installeras först, men inte äldre.
// Den ger kärnans version.
func (i *Installer) InstallKernel(ctx context.Context, manifest, signature []byte, kernel string) (string, error) {
	key := i.Key
	if key == "" {
		key = release.PublicKey
	}
	k, err := release.ParseKey(key)
	if err != nil {
		return "", err
	}
	m, err := release.Verify(k, manifest, signature)
	if err != nil {
		return "", err
	}
	if err := checkFile(m, KernelArtifact, kernel, "kärnan"); err != nil {
		return "", err
	}
	if release.Newer(i.Current, m.Version) {
		return "", ErrOlder
	}
	dir, err := os.MkdirTemp(i.TempDir, "ec-karna-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := extract(kernel, dir); err != nil {
		return "", fmt.Errorf("packa upp kärnan: %w", err)
	}
	kver, err := readKernelVersion(filepath.Join(dir, KernelVersionFile))
	if err != nil {
		return "", err
	}
	script := i.KernelScript
	if script == "" {
		script = DefaultKernelScript
	}
	args := []string{dir}
	if i.Root != "" {
		args = append(args, i.Root)
	}
	if out, err := exec.CommandContext(ctx, script, args...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s: %v: %s", filepath.Base(script), err, strings.TrimSpace(string(out)))
	}
	return kver, nil
}

// KernelVersion läser kärnans version ur en KernelArtifact.
func KernelVersion(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	zr, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return "", err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%s saknar %s", filepath.Base(file), KernelVersionFile)
		}
		if err != nil {
			return "", err
		}
		if filepath.Clean(h.Name) == KernelVersionFile && h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(io.LimitReader(tr, 256))
			if err != nil {
				return "", err
			}
			return parseKernelVersion(b)
		}
	}
}

func readKernelVersion(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("kärnan saknar %s: %w", KernelVersionFile, err)
	}
	return parseKernelVersion(b)
}

// parseKernelVersion godtar bara sådant som kan stå i ett filnamn på ESP.
func parseKernelVersion(b []byte) (string, error) {
	v := strings.TrimSpace(string(b))
	ok := v != "" && len(v) <= 64 && v[0] >= '0' && v[0] <= '9'
	const allowed = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-_"
	for _, r := range v {
		if !strings.ContainsRune(allowed, r) {
			ok = false
		}
	}
	if !ok {
		return "", fmt.Errorf("ogiltig kärnversion %q", v)
	}
	return v, nil
}

// extract packar upp en tar.zst till dir. Bara vanliga filer och kataloger,
// och inga sökvägar utanför dir.
func extract(file, dir string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	zr, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("ogiltig sökväg %q", h.Name)
		}
		p := filepath.Join(dir, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode)&0o755|0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		default:
			// Länkar och annat hoppas över.
		}
	}
}
