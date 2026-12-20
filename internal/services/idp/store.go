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

// authRequest är en pågående inloggning från en app.
type authRequest struct {
	ClientID      string
	RedirectURI   string
	State         string
	Nonce         string
	Scope         string
	CodeChallenge string
	// SAML är en väntande SAML-inloggning (se saml.go) i stället för OIDC.
	SAML    string
	expires time.Time
}

// grant är en utfärdad kod som byts mot token.
type grant struct {
	authRequest
	Identity Identity
	AuthTime time.Time
	expires  time.Time
}

type session struct {
	Identity Identity
	AuthTime time.Time
	// Passkey är sant om användaren loggade in med passkey (två faktorer:
	// enheten och dess upplåsning), inte med lösenord.
	Passkey bool
	expires time.Time
}

// ceremony är en pågående WebAuthn-registrering eller -inloggning.
type ceremony struct {
	data    webauthn.SessionData
	uid     string // vid registrering
	req     string // vid inloggning: authRequest som ska slutföras
	expires time.Time
}

// store håller kortlivat tillstånd i minnet. Efter en omstart får användarna
// logga in igen, vilket är acceptabelt.
type store struct {
	mu       sync.Mutex
	requests map[string]authRequest
	codes    map[string]grant
	sessions map[string]session
	failures map[string][]time.Time
	cers     map[string]ceremony
}

func newStore() *store {
	return &store{requests: map[string]authRequest{}, codes: map[string]grant{}, sessions: map[string]session{},
		failures: map[string][]time.Time{}, cers: map[string]ceremony{}}
}

func (s *store) putCeremony(c ceremony, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	id := randomID()
	c.expires = now.Add(5 * time.Minute)
	s.cers[id] = c
	return id
}

func (s *store) takeCeremony(id string, now time.Time) (ceremony, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cers[id]
	delete(s.cers, id)
	return c, ok && now.Before(c.expires)
}

func (s *store) hasRequest(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	return ok && now.Before(r.expires)
}

func (s *store) gc(now time.Time) {
	for k, v := range s.requests {
		if now.After(v.expires) {
			delete(s.requests, k)
		}
	}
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
	for k, v := range s.cers {
		if now.After(v.expires) {
			delete(s.cers, k)
		}
	}
	for k, v := range s.failures {
		if len(v) == 0 || now.Sub(v[len(v)-1]) > failureWindow {
			delete(s.failures, k)
		}
	}
}

func (s *store) putRequest(r authRequest, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gc(now)
	id := randomID()
	r.expires = now.Add(15 * time.Minute)
	s.requests[id] = r
	return id
}

func (s *store) takeRequest(id string, now time.Time) (authRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	delete(s.requests, id)
	return r, ok && now.Before(r.expires)
}

func (s *store) putCode(g grant, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := randomID()
	g.expires = now.Add(time.Minute)
	s.codes[code] = g
	return code
}

// takeCode hämtar och förbrukar en kod; den kan bara användas en gång.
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

// Spärr mot lösenordsgissning: efter maxFailures misslyckade försök för samma
// användarnamn inom failureWindow nekas fler försök tills fönstret passerat.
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
	s.failures[user] = recent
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
