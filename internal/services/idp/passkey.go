package idp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkey är en registrerad passkey.
type Passkey struct {
	Credential webauthn.Credential `json:"credential"`
	Name       string              `json:"name"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"lastUsed,omitempty"`
}

// ID är passkeyns id som base64url, för GUI:t.
func (p Passkey) ID() string { return base64.RawURLEncoding.EncodeToString(p.Credential.ID) }

type passkeyUser struct {
	// Handle är WebAuthn:s user handle: slumpat, inte användarnamnet, så att
	// det inte avslöjar något om användaren.
	Handle   []byte    `json:"handle"`
	Passkeys []Passkey `json:"passkeys"`
}

// passkeyStore sparar passkeys per användare i en JSON-fil.
type passkeyStore struct {
	path  string
	mu    sync.Mutex
	users map[string]*passkeyUser
}

func openPasskeys(path string) (*passkeyStore, error) {
	s := &passkeyStore{path: path, users: map[string]*passkeyUser{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.users)
}

func (s *passkeyStore) saveLocked() error {
	b, err := json.MarshalIndent(s.users, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// user returnerar användarens post, och skapar den (med nytt handle) om den saknas.
func (s *passkeyStore) userLocked(uid string) *passkeyUser {
	u, ok := s.users[uid]
	if !ok {
		h := make([]byte, 32)
		if _, err := rand.Read(h); err != nil {
			panic(err)
		}
		u = &passkeyUser{Handle: h}
		s.users[uid] = u
	}
	return u
}

func (s *passkeyStore) list(uid string) []Passkey {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[uid]
	if !ok {
		return nil
	}
	out := append([]Passkey(nil), u.Passkeys...)
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// webauthnUser ger en WebAuthn-användare för registrering.
func (s *passkeyStore) webauthnUser(id Identity) *waUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.userLocked(id.UID)
	return &waUser{uid: id.UID, display: id.Name, handle: u.Handle, creds: credentials(u)}
}

func credentials(u *passkeyUser) []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.Passkeys))
	for i, p := range u.Passkeys {
		out[i] = p.Credential
	}
	return out
}

// byHandle hittar användaren bakom ett user handle vid inloggning.
func (s *passkeyStore) byHandle(handle []byte) (string, *waUser, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for uid, u := range s.users {
		if bytes.Equal(u.Handle, handle) && len(u.Passkeys) > 0 {
			return uid, &waUser{uid: uid, handle: u.Handle, creds: credentials(u)}, true
		}
	}
	return "", nil, false
}

func (s *passkeyStore) add(uid string, c webauthn.Credential, name string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.userLocked(uid)
	u.Passkeys = append(u.Passkeys, Passkey{Credential: c, Name: name, Created: now})
	return s.saveLocked()
}

// used uppdaterar signaturräknaren efter en inloggning.
func (s *passkeyStore) used(uid string, c webauthn.Credential, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[uid]
	if !ok {
		return nil
	}
	for i := range u.Passkeys {
		if bytes.Equal(u.Passkeys[i].Credential.ID, c.ID) {
			u.Passkeys[i].Credential.Authenticator = c.Authenticator
			u.Passkeys[i].Credential.Flags = c.Flags
			u.Passkeys[i].LastUsed = now
		}
	}
	return s.saveLocked()
}

func (s *passkeyStore) remove(uid, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[uid]
	if !ok {
		return false, nil
	}
	for i, p := range u.Passkeys {
		if p.ID() == id {
			u.Passkeys = append(u.Passkeys[:i], u.Passkeys[i+1:]...)
			return true, s.saveLocked()
		}
	}
	return false, nil
}

// waUser implementerar webauthn.User.
type waUser struct {
	uid, display string
	handle       []byte
	creds        []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte   { return u.handle }
func (u *waUser) WebAuthnName() string { return u.uid }
func (u *waUser) WebAuthnDisplayName() string {
	if u.display != "" {
		return u.display
	}
	return u.uid
}
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }
