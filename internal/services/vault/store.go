// Package vault är företagets hemlighetsvalv. Det har två delar:
//
//   - Ett API över ömsesidig TLS (/v1/) där dirigenten och tjänsterna läser
//     och skriver hemligheter, t.ex. RADIUS-hemligheter och databaslösenord.
//   - En webbsida där personalen delar lösenord (allt under "delat/"),
//     bakom inloggning via identitetstjänsten.
//
// Allt sparas krypterat (AES-256-GCM) med en nyckel som dirigenten lägger i
// konfigurationskatalogen; datakatalogen ensam räcker inte för att läsa valvet.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry är en hemlighet.
type Entry struct {
	Title     string    `json:"title,omitempty"`
	Value     string    `json:"value"`
	Username  string    `json:"username,omitempty"`
	URL       string    `json:"url,omitempty"`
	Note      string    `json:"note,omitempty"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updatedBy"`
}

// ErrNotFound betyder att hemligheten inte finns.
var ErrNotFound = errors.New("hemligheten finns inte")

var pathRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}(/[a-z0-9][a-z0-9._-]{0,62}){0,7}$`)

// ValidPath kontrollerar en sökväg som "tjanster/radius/ap1".
func ValidPath(p string) bool { return len(p) <= 256 && pathRE.MatchString(p) }

// Store är det krypterade lagret.
type Store struct {
	path string
	aead cipher.AEAD

	mu      sync.Mutex
	entries map[string]Entry
}

// ParseKey läser en base64-kodad nyckel på 32 byte.
func ParseKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != 32 {
		return nil, errors.New("valvnyckeln måste vara 32 byte i base64")
	}
	return k, nil
}

// NewKey skapar en ny nyckel i base64.
func NewKey() string {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

// Open öppnar (eller skapar) valvet i path.
func Open(path string, key []byte) (*Store, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, aead: aead, entries: map[string]Entry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(b) < ns {
		return nil, errors.New("valvfilen är skadad")
	}
	plain, err := aead.Open(nil, b[:ns], b[ns:], []byte("ec-valv-v1"))
	if err != nil {
		return nil, errors.New("valvet kan inte låsas upp: fel nyckel eller skadad fil")
	}
	if err := json.Unmarshal(plain, &s.entries); err != nil {
		return nil, fmt.Errorf("valvfilen är skadad: %w", err)
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	plain, err := json.Marshal(s.entries)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := s.aead.Seal(nonce, nonce, plain, []byte("ec-valv-v1"))
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".valv-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Get hämtar en hemlighet.
func (s *Store) Get(path string) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[path]
	if !ok {
		return Entry{}, ErrNotFound
	}
	return e, nil
}

// Put sparar en hemlighet.
func (s *Store) Put(path string, e Entry) error {
	if !ValidPath(path) {
		return fmt.Errorf("ogiltig sökväg %q", path)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.entries[path]
	s.entries[path] = e
	if err := s.saveLocked(); err != nil {
		if had {
			s.entries[path] = old
		} else {
			delete(s.entries, path)
		}
		return err
	}
	return nil
}

// Generate skapar en slumpad hemlighet om den inte redan finns och
// returnerar den som gäller.
func (s *Store) Generate(path, by string) (Entry, bool, error) {
	if !ValidPath(path) {
		return Entry{}, false, fmt.Errorf("ogiltig sökväg %q", path)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[path]; ok {
		return e, false, nil
	}
	e := Entry{Value: RandomSecret(), Updated: time.Now().UTC(), UpdatedBy: by}
	s.entries[path] = e
	if err := s.saveLocked(); err != nil {
		delete(s.entries, path)
		return Entry{}, false, err
	}
	return e, true, nil
}

// Delete tar bort en hemlighet.
func (s *Store) Delete(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.entries[path]
	if !ok {
		return ErrNotFound
	}
	delete(s.entries, path)
	if err := s.saveLocked(); err != nil {
		s.entries[path] = old
		return err
	}
	return nil
}

// List returnerar sökvägarna under prefix, sorterade.
func (s *Store) List(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for p := range s.entries {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// RandomSecret är 32 slumpade tecken (192 bitar).
func RandomSecret() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
