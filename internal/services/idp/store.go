package idp

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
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
	expires       time.Time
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
	expires  time.Time
}

// store håller kortlivat tillstånd i minnet. Efter en omstart får användarna
// logga in igen, vilket är acceptabelt.
type store struct {
	mu       sync.Mutex
	requests map[string]authRequest
	codes    map[string]grant
	sessions map[string]session
	failures map[string][]time.Time
}

func newStore() *store {
	return &store{requests: map[string]authRequest{}, codes: map[string]grant{}, sessions: map[string]session{}, failures: map[string][]time.Time{}}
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

func (s *store) putSession(id Identity, now time.Time, ttl time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sid := randomID()
	s.sessions[sid] = session{Identity: id, AuthTime: now, expires: now.Add(ttl)}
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
