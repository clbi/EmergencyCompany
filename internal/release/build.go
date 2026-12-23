package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// HashFile gives the size and SHA-256 of a file.
func HashFile(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return File{}, err
	}
	return File{Name: filepath.Base(path), Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// BuildManifest creates the version file for a release. raw is the uncompressed
// image, parts its compressed parts in order and files other artifacts.
func BuildManifest(version, commit string, built time.Time, raw string, parts, files []string) (*Manifest, error) {
	m := &Manifest{Version: version, Commit: commit, Built: built.UTC().Truncate(time.Second)}
	for _, p := range append(append([]string{}, parts...), files...) {
		f, err := HashFile(p)
		if err != nil {
			return nil, err
		}
		m.Files = append(m.Files, f)
	}
	if raw != "" {
		img, err := HashFile(raw)
		if err != nil {
			return nil, err
		}
		m.Image = Image{Size: img.Size, SHA256: img.SHA256}
		for _, p := range parts {
			m.Image.Parts = append(m.Image.Parts, filepath.Base(p))
		}
	}
	return m, m.Validate()
}

// ReadChanges reads what scripts/changes.sh wrote.
func ReadChanges(path string) ([]Changes, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c []Changes
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Marshal gives the version file's bytes, which are signed.
func (m *Manifest) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
