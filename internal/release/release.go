// Package release hämtar och verifierar EmergencyCompanys signerade releaser
// från GitHub (ADR 0019).
//
// Varje release har en versionsfil, manifest.json, som är signerad med
// projektets ed25519-nyckel (manifest.json.sig). Versionsfilen anger
// versionen och storlek och SHA-256 för varje artefakt, bland annat
// USB-imagen i delar. Den publika nyckeln byggs in i programmen; ett program
// som byggts utan nyckel kan inte uppdatera sig.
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

// PublicKey är releasenyckelns publika del, base64-kodad. Den sätts vid bygge:
//
//	-ldflags "-X github.com/clbi/emergencycompany/internal/release.PublicKey=..."
//
// Tom betyder att programmet inte kan uppdatera sig.
var PublicKey = ""

// DefaultBaseURL är releasesidan för repot på GitHub.
const DefaultBaseURL = "https://github.com/clbi/EmergencyCompany/releases"

// ManifestName och SignatureName är versionsfilen och dess signatur i varje release.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.json.sig"
)

// ErrNoKey betyder att programmet byggts utan releasenyckel.
var ErrNoKey = errors.New("programmet är byggt utan releasenyckel och kan inte uppdatera sig")

// ErrSignature betyder att versionsfilen inte är signerad med releasenyckeln.
var ErrSignature = errors.New("versionsfilens signatur stämmer inte")

// File är en artefakt i releasen.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Image är USB-imagen: zstd-komprimerad och delad i Parts (namn i Files), som
// tillsammans packas upp till Size byte med kontrollsumman SHA256.
type Image struct {
	Parts  []string `json:"parts"`
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
}

// Manifest är innehållet i versionsfilen.
type Manifest struct {
	Version string    `json:"version"`
	Commit  string    `json:"commit"`
	Built   time.Time `json:"built"`
	Files   []File    `json:"files"`
	Image   Image     `json:"image"`
}

var (
	versionRE = regexp.MustCompile(`^v\d{4}\.\d{2}\.\d{2}(\.\d+)?$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate kontrollerar att versionsfilen är rimlig, så att inga namn kan
// peka utanför releasen.
func (m *Manifest) Validate() error {
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("ogiltig version %q", m.Version)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !nameRE.MatchString(f.Name) || f.Name == ManifestName || f.Name == SignatureName {
			return fmt.Errorf("ogiltigt filnamn %q", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("filen %s finns två gånger", f.Name)
		}
		seen[f.Name] = true
		if f.Size < 0 || !sha256RE.MatchString(f.SHA256) {
			return fmt.Errorf("ogiltig storlek eller kontrollsumma för %s", f.Name)
		}
	}
	if len(m.Image.Parts) > 0 {
		for _, p := range m.Image.Parts {
			if !seen[p] {
				return fmt.Errorf("imagens del %s saknas bland filerna", p)
			}
		}
		if m.Image.Size <= 0 || !sha256RE.MatchString(m.Image.SHA256) {
			return errors.New("ogiltig storlek eller kontrollsumma för imagen")
		}
	}
	return nil
}

// File returnerar artefakten med namnet name.
func (m *Manifest) File(name string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// HasImage säger om releasen innehåller en USB-image.
func (m *Manifest) HasImage() bool { return len(m.Image.Parts) > 0 }

// ParseKey avkodar en base64-kodad publik nyckel.
func ParseKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrNoKey
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("ogiltig publik releasenyckel")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey avkodar en base64-kodad privat nyckel: antingen fröet (32
// byte) eller hela nyckeln (64 byte).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("den privata releasenyckeln är inte base64")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]), nil
	}
	return nil, fmt.Errorf("den privata releasenyckeln har fel längd (%d byte)", len(b))
}

// Sign signerar versionsfilen och returnerar signaturen base64-kodad.
func Sign(key ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)) + "\n")
}

// Verify kontrollerar signaturen och tolkar versionsfilen.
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

// Newer säger om versionen candidate är nyare än current. En version som inte
// går att tolka (till exempel "dev") räknas som äldst. git describe-versioner
// som v2026.12.20-3-gabc räknas som något nyare än sin tagg.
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

// parse ger [år, månad, dag, löpnummer, efter taggen].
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

// Client hämtar releaser.
type Client struct {
	HTTP    *http.Client // nil betyder http.DefaultClient
	BaseURL string       // tom betyder DefaultBaseURL
	Key     string       // base64-kodad publik nyckel; tom betyder PublicKey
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

// Latest hämtar och verifierar versionsfilen för den senaste releasen.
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
		return nil, fmt.Errorf("%s är för stor", url)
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
		return nil, fmt.Errorf("hämta %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// fileURL är adressen till en artefakt i releasen m.
func (c *Client) fileURL(m *Manifest, name string) string {
	return c.base() + "/download/" + m.Version + "/" + name
}

// Fetch hämtar artefakten name ur releasen m till dst och kontrollerar storlek
// och SHA-256. Vid fel har dst kanske fått en del av innehållet; den som
// anropar ska då kasta det.
func (c *Client) Fetch(ctx context.Context, m *Manifest, name string, dst io.Writer) error {
	f, ok := m.File(name)
	if !ok {
		return fmt.Errorf("releasen %s har ingen fil %s", m.Version, name)
	}
	r := &partsReader{ctx: ctx, c: c, m: m, files: []File{f}}
	defer func() { _ = r.Close() }()
	_, err := io.Copy(dst, r)
	return err
}

// partsReader läser artefakter efter varandra och kontrollerar varje del.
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
			return 0, fmt.Errorf("%s är större än versionsfilen anger", f.Name)
		}
		if err == io.EOF {
			_ = r.cur.Close()
			r.cur = nil
			r.files = r.files[1:]
			if r.n != f.Size || hex.EncodeToString(r.h.Sum(nil)) != f.SHA256 {
				return 0, fmt.Errorf("%s: storlek eller kontrollsumma stämmer inte", f.Name)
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
