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

// Passkey is a registered passkey.
type Passkey struct {
	Credential webauthn.Credential `json:"credential"`
	Name       string              `json:"name"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"lastUsed,omitempty"`
}

// ID is the passkey's id as base64url, for the GUI.
func (p Passkey) ID() string { return base64.RawURLEncoding.EncodeToString(p.Credential.ID) }

type passkeyUser struct {
	// Number is the account's number in the directory. The passkeys only work
	// for that account, not for a later one with the same username.
	Number int `json:"number"`
	// Handle is WebAuthn's user handle: random, not the username, so that it
	// reveals nothing about the user.
	Handle   []byte    `json:"handle"`
	Passkeys []Passkey `json:"passkeys"`
}

// passkeyStore stores passkeys per user in a JSON file.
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

// ownLocked returns the account's entry, or nil. An entry that belonged to an
// earlier account with the same username does not count.
func (s *passkeyStore) ownLocked(id Identity) *passkeyUser {
	if u, ok := s.users[id.UID]; ok && u.Number == id.Number {
		return u
	}
	return nil
}

// userLocked returns the account's entry, and creates it (with a new handle)
// if missing. It then replaces that of an earlier account.
func (s *passkeyStore) userLocked(id Identity) *passkeyUser {
	u := s.ownLocked(id)
	if u == nil {
		h := make([]byte, 32)
		if _, err := rand.Read(h); err != nil {
			panic(err)
		}
		u = &passkeyUser{Number: id.Number, Handle: h}
		s.users[id.UID] = u
	}
	return u
}

func (s *passkeyStore) list(id Identity) []Passkey {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ownLocked(id)
	if u == nil {
		return nil
	}
	out := append([]Passkey(nil), u.Passkeys...)
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// webauthnUser gives a WebAuthn user for registration.
func (s *passkeyStore) webauthnUser(id Identity) *waUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.userLocked(id)
	return &waUser{uid: id.UID, number: id.Number, display: id.Name, handle: u.Handle, creds: credentials(u)}
}

func credentials(u *passkeyUser) []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.Passkeys))
	for i, p := range u.Passkeys {
		out[i] = p.Credential
	}
	return out
}

// byHandle finds the user behind a user handle at sign-in. The caller must
// check that the directory's account still has the same number.
func (s *passkeyStore) byHandle(handle []byte) (*waUser, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for uid, u := range s.users {
		if bytes.Equal(u.Handle, handle) && len(u.Passkeys) > 0 {
			return &waUser{uid: uid, number: u.Number, handle: u.Handle, creds: credentials(u)}, true
		}
	}
	return nil, false
}

func (s *passkeyStore) add(id Identity, c webauthn.Credential, name string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.userLocked(id)
	u.Passkeys = append(u.Passkeys, Passkey{Credential: c, Name: name, Created: now})
	return s.saveLocked()
}

// used updates the signature counter after a sign-in.
func (s *passkeyStore) used(id Identity, c webauthn.Credential, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ownLocked(id)
	if u == nil {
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

func (s *passkeyStore) remove(id Identity, passkey string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.ownLocked(id)
	if u == nil {
		return false, nil
	}
	for i, p := range u.Passkeys {
		if p.ID() == passkey {
			u.Passkeys = append(u.Passkeys[:i], u.Passkeys[i+1:]...)
			return true, s.saveLocked()
		}
	}
	return false, nil
}

// waUser implementerar webauthn.User.
type waUser struct {
	uid, display string
	number       int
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
