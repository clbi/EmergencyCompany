// Package release fetches and verifies EmergencyCompany's signed releases
// from GitHub (ADR 0019).
//
// Each release has a version file, manifest.json, which is signed with
// the project's ed25519 key (manifest.json.sig). The version file gives
// the version and the size and SHA-256 of each artifact, among them
// the USB image in parts. The public key is built into the programs; a program
// built without a key cannot update itself.
package release

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PublicKey is the release key's public part, base64-encoded. It is set at build time:
//
//	-ldflags "-X github.com/clbi/emergencycompany/internal/release.PublicKey=..."
//
// Empty means that the program cannot update itself.
var PublicKey = ""

// DefaultBaseURL is the repo's release page on GitHub.
const DefaultBaseURL = "https://github.com/clbi/EmergencyCompany/releases"

// ManifestName and SignatureName are the version file and its signature in each release.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.json.sig"
)

// ErrNoKey means that the program was built without a release key.
var ErrNoKey = errors.New("the program is built without a release key and cannot update itself")

// ErrSignature means that the version file is not signed with the release key.
var ErrSignature = errors.New("the version file's signature does not match")

// File is an artifact in the release.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Image is the USB image: zstd-compressed and split into Parts (names in Files), which
// together unpack to Size bytes with the checksum SHA256.
type Image struct {
	Parts  []string `json:"parts"`
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
}

// Manifest is the content of the version file.
type Manifest struct {
	Version string    `json:"version"`
	Commit  string    `json:"commit"`
	Built   time.Time `json:"built"`
	Files   []File    `json:"files"`
	Image   Image     `json:"image"`
	// Changes are what is new in this release and the ones before it, newest
	// first, for the conductor's Updates page. Older releases have none.
	Changes []Changes `json:"changes,omitempty"`
}

// Changes are what is new in a release compared with the one before it.
type Changes struct {
	Version string   `json:"version"`
	Changes []string `json:"changes"`
}

var (
	versionRE = regexp.MustCompile(`^v\d{4}\.\d{2}\.\d{2}(\.\d+)?$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks that the version file is reasonable, so that no names can
// point outside the release.
func (m *Manifest) Validate() error {
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("invalid version %q", m.Version)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !nameRE.MatchString(f.Name) || f.Name == ManifestName || f.Name == SignatureName {
			return fmt.Errorf("invalid file name %q", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("the file %s exists twice", f.Name)
		}
		seen[f.Name] = true
		if f.Size < 0 || !sha256RE.MatchString(f.SHA256) {
			return fmt.Errorf("invalid size or checksum for %s", f.Name)
		}
	}
	if len(m.Image.Parts) > 0 {
		for _, p := range m.Image.Parts {
			if !seen[p] {
				return fmt.Errorf("the image's part %s is missing among the files", p)
			}
		}
		if m.Image.Size <= 0 || !sha256RE.MatchString(m.Image.SHA256) {
			return errors.New("invalid size or checksum for the image")
		}
	}
	return nil
}

// File returns the artifact with the name name.
func (m *Manifest) File(name string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// HasImage says whether the release contains a USB image.
func (m *Manifest) HasImage() bool { return len(m.Image.Parts) > 0 }

// ParseKey decodes a base64-encoded public key.
func ParseKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrNoKey
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public release key")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a base64-encoded private key: either the seed (32
// bytes) or the whole key (64 bytes).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("the private release key is not base64")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]), nil
	}
	return nil, fmt.Errorf("the private release key has the wrong length (%d bytes)", len(b))
}

// Sign signs the version file and returns the signature base64-encoded.
func Sign(key ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)) + "\n")
}

// Verify checks the signature and interprets the version file.
func Verify(key ed25519.PublicKey, manifest, sig []byte) (*Manifest, error) {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, manifest, s) {
		return nil, ErrSignature
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("tolka versionsfilen: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Newer says whether the version candidate is newer than current. A version that
// cannot be interpreted (for example "dev") counts as oldest. git describe versions
// like v2026.12.20-3-gabc count as somewhat newer than their tag.
func Newer(candidate, current string) bool {
	return compare(candidate, current) > 0
}

func compare(a, b string) int {
	pa, oka := parse(a)
	pb, okb := parse(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range pa {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// parse gives [year, month, day, sequence number, after the tag].
func parse(v string) ([5]int, bool) {
	var p [5]int
	if !strings.HasPrefix(v, "v") {
		return p, false
	}
	v = strings.TrimPrefix(v, "v")
	if i := strings.Index(v, "-"); i >= 0 {
		// git describe: v2026.12.20-3-gabcdef(-dirty)
		rest := strings.SplitN(v[i+1:], "-", 2)
		n, err := strconv.Atoi(rest[0])
		if err != nil {
			return p, false
		}
		p[4] = n
		v = v[:i]
	}
	f := strings.Split(v, ".")
	if len(f) != 3 && len(f) != 4 {
		return p, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil {
			return p, false
		}
		p[i] = n
	}
	return p, true
}

// Client fetches releases.
type Client struct {
	HTTP    *http.Client // nil means http.DefaultClient
	BaseURL string       // empty means DefaultBaseURL
	Key     string       // base64-encoded public key; empty means PublicKey
}

func (c *Client) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// Latest fetches and verifies the version file of the latest release.
func (c *Client) Latest(ctx context.Context) (*Manifest, error) {
	k := c.Key
	if k == "" {
		k = PublicKey
	}
	key, err := ParseKey(k)
	if err != nil {
		return nil, err
	}
	man, err := c.get(ctx, c.base()+"/latest/download/"+ManifestName, 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, c.base()+"/latest/download/"+SignatureName, 1<<10)
	if err != nil {
		return nil, err
	}
	return Verify(key, man, sig)
}

func (c *Client) get(ctx context.Context, url string, max int64) ([]byte, error) {
	resp, err := c.open(ctx, url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is too large", url)
	}
	return b, nil
}

func (c *Client) open(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("fetch %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// fileURL is the address of an artifact in the release m.
func (c *Client) fileURL(m *Manifest, name string) string {
	return c.base() + "/download/" + m.Version + "/" + name
}

// Fetch fetches the artifact name from the release m to dst and checks size
// and SHA-256. On error dst may have got part of the content; the
// caller should then discard it.
func (c *Client) Fetch(ctx context.Context, m *Manifest, name string, dst io.Writer) error {
	f, ok := m.File(name)
	if !ok {
		return fmt.Errorf("the release %s has no file %s", m.Version, name)
	}
	r := &partsReader{ctx: ctx, c: c, m: m, files: []File{f}}
	defer func() { _ = r.Close() }()
	_, err := io.Copy(dst, r)
	return err
}

// partsReader reads artifacts one after another and checks each part.
type partsReader struct {
	ctx   context.Context
	c     *Client
	m     *Manifest
	files []File
	cur   io.ReadCloser
	h     hash.Hash
	n     int64
}

func (r *partsReader) Read(p []byte) (int, error) {
	for {
		if r.cur == nil {
			if len(r.files) == 0 {
				return 0, io.EOF
			}
			body, err := r.c.open(r.ctx, r.c.fileURL(r.m, r.files[0].Name))
			if err != nil {
				return 0, err
			}
			r.cur, r.h, r.n = body, sha256.New(), 0
		}
		f := r.files[0]
		n, err := r.cur.Read(p)
		r.h.Write(p[:n])
		r.n += int64(n)
		if r.n > f.Size {
			return 0, fmt.Errorf("%s is larger than the version file says", f.Name)
		}
		if err == io.EOF {
			_ = r.cur.Close()
			r.cur = nil
			r.files = r.files[1:]
			if r.n != f.Size || hex.EncodeToString(r.h.Sum(nil)) != f.SHA256 {
				return 0, fmt.Errorf("%s: size or checksum does not match", f.Name)
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		if err != nil {
			return n, err
		}
		return n, nil
	}
}

func (r *partsReader) Close() error {
	if r.cur != nil {
		err := r.cur.Close()
		r.cur = nil
		return err
	}
	return nil
}
