package idp

import (
	"crypto/rand"

	"encoding/base64"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// authRequest is an ongoing sign-in from an app. The browser keeps it, sealed.
type authRequest struct {
	ClientID      string
	RedirectURI   string
	State         string
	Nonce         string
	Scope         string
	CodeChallenge string
	// SAML is a pending SAML sign-in (see saml.go) instead of OIDC.
	SAML    *samlPending `json:",omitempty"`
	Expires time.Time
}

// grant is an issued code exchanged for tokens.
type grant struct {
	authRequest
	Identity Identity
	AuthTime time.Time
	expires  time.Time
}

type session struct {
	Identity Identity
	AuthTime time.Time
	// Passkey is true if the user signed in with a passkey (two factors: the
	// device and its unlocking), not with a password.
	Passkey bool
	expires time.Time
}

// ceremony is an ongoing WebAuthn registration or sign-in. The browser keeps
// it, sealed.
type ceremony struct {
	Data    webauthn.SessionData
	UID     string       `json:",omitempty"` // at registration
	Request *authRequest `json:",omitempty"` // at sign-in: what to complete
	Expires time.Time
}

const (
	requestTTL  = 15 * time.Minute
	ceremonyTTL = 5 * time.Minute
	// maxRequest is the most an app may send along with a sign-in, in bytes.
	// It has to fit in the sign-in page's form.
	maxRequest = 4096
	// maxForm is the largest form or JSON the service receives.
	maxForm = 64 << 10
)

// store keeps short-lived state in memory. After a restart the users have to
// sign in again, which is acceptable. Nothing is kept for someone who has not
// signed in, except failed attempts, which are small and forgotten quickly.
type store struct {
	mu sync.Mutex
	sealer
	codes    map[string]grant
	sessions map[string]session
	failures map[string][]time.Time
	// spent are the challenges of finished ceremonies, so that a response
	// cannot be used twice.
	spent map[string]time.Time
}

func newStore() *store {
	return &store{sealer: newSealer(), codes: map[string]grant{}, sessions: map[string]session{},
		failures: map[string][]time.Time{}, spent: map[string]time.Time{}}
}

func (s *store) sealCeremony(c ceremony, now time.Time) string {
	c.Expires = now.Add(ceremonyTTL)
	return s.seal("ceremony", c)
}

func (s *store) openCeremony(token string, now time.Time) (ceremony, bool) {
	var c ceremony
	ok := s.open("ceremony", token, &c)
	return c, ok && now.Before(c.Expires)
}

// spend uses up a ceremony after an approved response. It is false if the
// ceremony was already used.
func (s *store) spend(c ceremony, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	if _, used := s.spent[c.Data.Challenge]; used {
		return false
	}
	s.spent[c.Data.Challenge] = c.Expires
	return true
}

func (s *store) gc(now time.Time) {
	for k, v := range s.codes {
		if now.After(v.expires) {
			delete(s.codes, k)
		}
	}
	for k, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, k)
		}
	}
	for k, expires := range s.spent {
		if now.After(expires) {
			delete(s.spent, k)
		}
	}
	for k, v := range s.failures {
		if len(v) == 0 || now.Sub(v[len(v)-1]) > failureWindow {
			delete(s.failures, k)
		}
	}
}

func (s *store) sealRequest(r authRequest, now time.Time) string {
	r.Expires = now.Add(requestTTL)
	return s.seal("request", r)
}

func (s *store) openRequest(token string, now time.Time) (authRequest, bool) {
	var r authRequest
	ok := s.open("request", token, &r)
	return r, ok && now.Before(r.Expires)
}

func (s *store) putCode(g grant, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	code := randomID()
	g.expires = now.Add(time.Minute)
	s.codes[code] = g
	return code
}

// takeCode fetches and consumes a code; it can only be used once.
func (s *store) takeCode(code string, now time.Time) (grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.codes[code]
	delete(s.codes, code)
	return g, ok && now.Before(g.expires)
}

func (s *store) putSession(id Identity, now time.Time, ttl time.Duration, passkey bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	sid := randomID()
	s.sessions[sid] = session{Identity: id, AuthTime: now, Passkey: passkey, expires: now.Add(ttl)}
	return sid
}

func (s *store) session(sid string, now time.Time) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.sessions[sid]
	return ss, ok && now.Before(ss.expires)
}

func (s *store) deleteSession(sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sid)
}

// Lockout against password guessing: after maxFailures failed attempts for the
// same username within failureWindow, further attempts are denied until the window has passed.
const (
	maxFailures   = 5
	failureWindow = 5 * time.Minute
)

func (s *store) locked(user string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var recent []time.Time
	for _, t := range s.failures[user] {
		if now.Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	return len(recent) >= maxFailures
}

func (s *store) fail(user string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	s.failures[user] = append(s.failures[user], now)
}

func (s *store) succeed(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, user)
}
