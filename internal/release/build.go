package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// HashFile ger storlek och SHA-256 för en fil.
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

// BuildManifest skapar versionsfilen för en release. raw är den okomprimerade
// imagen, parts dess komprimerade delar i ordning och files övriga artefakter.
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

// Marshal ger versionsfilens byte, som signeras.
func (m *Manifest) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
