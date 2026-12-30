// Package programuppdatering updates our programs (conductor, vardagent,
// ec-svc, ec-klient and others) on an installed conductor or host from a
// signed release (ADR 0021). The conductor fetches the release; each machine
// checks the signature itself before it installs.
package programupdate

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

// Artifact is the programs in the release: all of bin/ from the image build.
const Artifact = "ec-program-linux-amd64.tar.zst"

// KernelArtifact is the kernel in the release (issue #146): the UKI from the image build,
// the kernel modules and the file KernelVersionFile with the kernel's version. Older
// releases have none.
//
// Up to v2026.12.28 it was called ec-karna-linux-amd64.tar.zst. Hosts with those
// versions refuse the programs from every release whose version file lists that
// name, so it must never be used again: they could then not be updated.
const KernelArtifact = "ec-kernel-linux-amd64.tar.zst"

// KernelVersionFile is the file in KernelArtifact with the kernel's version (uname -r).
const KernelVersionFile = "karnversion"

// DefaultScript puts the programs in place (image/mkosi.extra).
const DefaultScript = "/usr/lib/emergencycompany/installera-program"

// DefaultKernelScript puts the kernel in place (image/mkosi.extra).
const DefaultKernelScript = "/usr/lib/emergencycompany/installera-karna"

// Bundle is a fetched release: the signed version file, the programs and
// the kernel.
type Bundle struct {
	Manifest  []byte
	Signature []byte
	// Programs is the path to Artifact.
	Programs string
	// Kernel is the path to KernelArtifact, empty if the release has
	// no kernel.
	Kernel string
}

// Bundle files in a directory.
const (
	manifestFile  = release.ManifestName
	signatureFile = release.SignatureName
)

// Verify checks the signature with key (base64; empty means
// release.PublicKey) and that the programs and the kernel match the version
// file. A release with a kernel is not whole without it.
func (b Bundle) Verify(key string) (*release.Manifest, error) {
	m, err := b.verifyPrograms(key)
	if err != nil {
		return nil, err
	}
	if _, ok := m.File(KernelArtifact); ok && b.Kernel == "" {
		return nil, fmt.Errorf("the kernel in %s is missing", m.Version)
	}
	if b.Kernel != "" {
		if err := checkFile(m, KernelArtifact, b.Kernel, "the kernel"); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// verifyPrograms is Verify without the kernel.
func (b Bundle) verifyPrograms(key string) (*release.Manifest, error) {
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
	return m, nil
}

// checkFile checks that the file path is the artifact name in m.
func checkFile(m *release.Manifest, name, path, what string) error {
	f, ok := m.File(name)
	if !ok {
		return fmt.Errorf("the release %s does not have %s", m.Version, what)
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
		return fmt.Errorf("%s does not match the version file for %s", what, m.Version)
	}
	return nil
}

// Load reads a fetched release from dir.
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

// Download fetches the latest release to dir if it is newer than current.
// It gives nil if there is no newer one. Without a release key in the build
// it gives release.ErrNoKey. progress, if not nil, is called when a newer release
// has been found and then as its files are fetched, which takes a while: done of
// size bytes.
func Download(ctx context.Context, c *release.Client, current, dir string, progress func(m *release.Manifest, done, size int64)) (*release.Manifest, error) {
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
		return nil, fmt.Errorf("the release %s has no programs", m.Version)
	}
	// Already fetched?
	if b, err := Load(dir); err == nil {
		if have, err := b.Verify(key); err == nil && have.Version == m.Version {
			return have, nil
		}
	}
	names := []string{Artifact}
	if _, ok := m.File(KernelArtifact); ok {
		names = append(names, KernelArtifact)
	}
	count := &counter{}
	for _, name := range names {
		f, _ := m.File(name)
		count.size += f.Size
	}
	if progress != nil {
		count.report = func(done, size int64) { progress(m, done, size) }
		count.report(0, count.size)
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, name := range names {
		tmp := filepath.Join(dir, name+".ny")
		f, err := os.Create(tmp)
		if err != nil {
			return nil, err
		}
		err = c.Fetch(ctx, m, name, io.MultiWriter(f, count))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("fetch %s in %s: %w", name, m.Version, err)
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

// counter reports how much has been written to it, of size bytes.
type counter struct {
	done, size int64
	report     func(done, size int64)
}

func (c *counter) Write(p []byte) (int, error) {
	c.done += int64(len(p))
	if c.report != nil {
		c.report(c.done, c.size)
	}
	return len(p), nil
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
		return nil, fmt.Errorf("fetch %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is too large", url)
	}
	return b, nil
}

// Installer installs a fetched release on this machine.
type Installer struct {
	// Current is the machine's version; only newer releases are installed.
	Current string
	// Key is the release key (base64); empty means release.PublicKey.
	Key string
	// Script puts the programs in place; empty means DefaultScript.
	Script string
	// KernelScript puts the kernel in place; empty means DefaultKernelScript.
	KernelScript string
	// Root is passed to the script; empty means /.
	Root string
	// TempDir is where the programs are unpacked; empty means os.TempDir.
	TempDir string
}

// ErrNotNewer means that the release is not newer than the machine's version.
var ErrNotNewer = errors.New("the release is not newer than the installed version")

// Install checks the programs in b and puts them in place. The caller
// then restarts itself. The kernel is not needed: a host gets it afterwards in
// a call of its own (InstallKernel).
func (i *Installer) Install(ctx context.Context, b Bundle) (*release.Manifest, error) {
	m, err := b.verifyPrograms(i.Key)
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

// ErrOlder means that the release is older than the machine's programs, so that an
// old kernel cannot be installed with an old signed release.
var ErrOlder = errors.New("the release is older than the installed version")

// InstallKernel checks the kernel in a signed release and puts it
// in place with KernelScript (DefaultKernelScript if empty): the UKI on the ESP with
// boot counting and the modules under /usr/lib/modules. The machine restarts
// with it in the maintenance window. The release may be the same version as
// the machine's programs, since the programs are installed first, but not older.
// It gives the kernel's version.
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
	if err := checkFile(m, KernelArtifact, kernel, "the kernel"); err != nil {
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
		return "", fmt.Errorf("unpack the kernel: %w", err)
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

// KernelVersion reads the kernel's version from a KernelArtifact.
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
			return "", fmt.Errorf("%s lacks %s", filepath.Base(file), KernelVersionFile)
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
		return "", fmt.Errorf("the kernel lacks %s: %w", KernelVersionFile, err)
	}
	return parseKernelVersion(b)
}

// parseKernelVersion only accepts what can be in a file name on the ESP.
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
		return "", fmt.Errorf("invalid kernel version %q", v)
	}
	return v, nil
}

// extract unpacks a tar.zst to dir. Only ordinary files and directories,
// and no paths outside dir.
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
			return fmt.Errorf("invalid path %q", h.Name)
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
			// Links and other things are skipped.
		}
	}
}
