// Package weblogin is sign-in via the identity service (OpenID Connect)
// for the services' own web pages, e.g. the vault and the VPN page. The
// sessions are kept in memory; after a restart you sign in again, which with
// the identity service's own session happens without questions. A service that
// is used all day can keep them in a store of its own (KeepSessions).
package weblogin

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
)

const (
	sessionTTL = 8 * time.Hour
	flowTTL    = 10 * time.Minute
	// maxNext is the longest address to return to. The flow has to fit in a
	// cookie, which is at most 4096 bytes.
	maxNext = 1024
	// hostPrefix makes the browser refuse a cookie that another site under the
	// company's domain has set, for example one of the company's own apps.
	// Otherwise such a site could sign people in as someone else.
	hostPrefix = "__Host-"
)

type session struct {
	user    string
	groups  []string
	expires time.Time
}

// flow is a sign-in that has been started. It is kept encrypted in the
// browser's cookie and not here, so that nobody can fill the memory by
// starting sign-ins.
type flow struct {
	oidcclient.Flow
	Expires time.Time
	// Next is the page to show after the sign-in.
	Next string
}

// SessionStore keeps sessions outside the memory. id is a hash of the cookie,
// so the store does not contain anything that can be used to sign in.
type SessionStore interface {
	SaveSession(id, user string, expires time.Time) error
	// Session returns the user, or "" if there is no such session any more.
	Session(id string) (user string, err error)
	DeleteSession(id string) error
}

// Auth handles the sign-in for a web page.
type Auth struct {
	oidc   *oidcclient.Client
	groups []string
	cookie string
	log    *slog.Logger
	now    func() time.Time
	store  SessionStore // nil: in memory
	ttl    time.Duration
	// flows encrypts the started sign-ins. The key is new at each start.
	flows cipher.AEAD

	mu       sync.Mutex
	sessions map[string]session
}

// New creates the sign-in. oidc may be nil; then signing in is not possible.
// groups, if set, limits which groups may sign in. cookie is the session
// cookie's name and should be unique per service; see CookieName.
func New(oidc *oidcclient.Client, groups []string, cookie string, log *slog.Logger) *Auth {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Auth{oidc: oidc, groups: groups, cookie: CookieName(cookie), log: log, now: time.Now, ttl: sessionTTL,
		flows: newAEAD(), sessions: map[string]session{}}
}

// CookieName is what the session cookie of a service is called in the browser.
func CookieName(cookie string) string { return hostPrefix + cookie }

func newAEAD() cipher.AEAD {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		panic(err)
	}
	return a
}

func (a *Auth) sealFlow(f flow) (string, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(a.flows.Seal(nil, nil, b, nil)), nil
}

// openFlow returns the sign-in in a cookie, if it was started here and has not
// expired.
func (a *Auth) openFlow(cookie string) (f flow, ok bool) {
	b, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil {
		return f, false
	}
	if b, err = a.flows.Open(nil, nil, b, nil); err != nil || json.Unmarshal(b, &f) != nil {
		return flow{}, false
	}
	return f, a.now().Before(f.Expires)
}

// KeepSessions keeps the sessions in st for ttl, instead of in memory. The
// groups from the sign-in are not kept, so InGroup is always false: the service
// looks them up itself. Call it before the first request.
func (a *Auth) KeepSessions(st SessionStore, ttl time.Duration) { a.store, a.ttl = st, ttl }

func sessionID(cookie string) string {
	h := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(h[:])
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SecurityHeaders sets the headers all pages should have.
func SecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

// WriteJSON writes a JSON response that must not be cached.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Register adds /login, /oidc/callback, /logout and /api/me.
func (a *Auth) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /oidc/callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /api/me", a.API(func(w http.ResponseWriter, _ *http.Request, user string) {
		WriteJSON(w, http.StatusOK, map[string]string{"user": user})
	}))
}

// User returns the signed-in user, or "".
func (a *Auth) User(r *http.Request) string {
	s, _ := a.current(r)
	return s.user
}

// SessionID returns what the request's session is called in the SessionStore,
// for a service that ties something to the session. It is only of use after
// User or API has accepted the request.
func (a *Auth) SessionID(r *http.Request) string {
	ck, err := r.Cookie(a.cookie)
	if err != nil {
		return ""
	}
	return sessionID(ck.Value)
}

// InGroup says whether the signed-in user is in any of groups, according
// to the identity service at sign-in.
func (a *Auth) InGroup(r *http.Request, groups ...string) bool {
	s, ok := a.current(r)
	return ok && slices.ContainsFunc(s.groups, func(g string) bool { return slices.Contains(groups, g) })
}

func (a *Auth) current(r *http.Request) (session, bool) {
	ck, err := r.Cookie(a.cookie)
	if err != nil {
		return session{}, false
	}
	if a.store != nil {
		user, err := a.store.Session(sessionID(ck.Value))
		if err != nil {
			a.log.Error("the session could not be read", "error", err)
		}
		return session{user: user}, err == nil && user != ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[ck.Value]
	if !ok || a.now().After(s.expires) {
		delete(a.sessions, ck.Value)
		return session{}, false
	}
	return s, true
}

// Page sends anyone not signed in to /login.
func (a *Auth) Page(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		SecurityHeaders(w.Header())
		if a.User(r) == "" {
			to := "/login"
			if r.URL.RequestURI() != "/" {
				to += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	}
}

// API requires sign-in, and for changes that the call comes from the same
// site: JSON for PUT and POST, and the header X-Requested-With for DELETE.
func (a *Auth) API(fn func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		SecurityHeaders(w.Header())
		user := a.User(r)
		if user == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in, reload the page"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
				WriteJSON(w, http.StatusForbidden, map[string]string{"error": "wrong origin"})
				return
			}
			if r.Header.Get("X-Requested-With") == "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				WriteJSON(w, http.StatusForbidden, map[string]string{"error": "the call must come from the page"})
				return
			}
		}
		fn(w, r, user)
	}
}

// localPath returns p if it is a page on this site, otherwise the start page.
func localPath(p string) string {
	u, err := url.Parse(p)
	if err != nil || len(p) > maxNext || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t;") {
		return "/"
	}
	return p
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	SecurityHeaders(w.Header())
	if a.oidc == nil {
		http.Error(w, "The identity service is not set up for this page.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	target, f, err := a.oidc.Start(ctx)
	if err != nil {
		a.log.Warn("the identity service is not responding", "error", err)
		http.Error(w, "The identity service is not responding. Try again in a while.", http.StatusBadGateway)
		return
	}
	sealed, err := a.sealFlow(flow{Flow: f, Expires: a.now().Add(flowTTL), Next: localPath(r.URL.Query().Get("next"))})
	if err != nil {
		a.log.Error("the sign-in could not be started", "error", err)
		http.Error(w, "The sign-in could not be started.", http.StatusInternalServerError)
		return
	}
	// Lax, because the return from the identity service comes from another site.
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: sealed, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(flowTTL.Seconds())})
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	SecurityHeaders(w.Header())
	fail := func(code int, msg string) { http.Error(w, msg, code) }
	ck, err := r.Cookie(a.cookie + "_flow")
	if err != nil {
		fail(http.StatusBadRequest, "The sign-in has expired. Go to the start page and try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: "", Path: "/", Secure: true, MaxAge: -1})
	f, ok := a.openFlow(ck.Value)
	if !ok || a.oidc == nil {
		fail(http.StatusBadRequest, "The sign-in has expired. Go to the start page and try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	claims, err := a.oidc.Finish(ctx, f.Flow, r.URL.Query())
	if err != nil {
		a.log.Warn("sign-in failed", "error", err)
		fail(http.StatusForbidden, "The sign-in failed.")
		return
	}
	user := claims.String("preferred_username")
	if user == "" {
		user = claims.String("sub")
	}
	if len(a.groups) > 0 && !slices.ContainsFunc(claims.Strings("groups"), func(g string) bool { return slices.Contains(a.groups, g) }) {
		a.log.Warn("sign-in denied, wrong group", "user", user)
		fail(http.StatusForbidden, "Your account may not use this page.")
		return
	}
	id, err := a.start(user, claims.Strings("groups"))
	if err != nil {
		a.log.Error("the session could not be saved", "user", user, "error", err)
		fail(http.StatusServiceUnavailable, "The sign-in could not be completed. Try again in a while.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: id, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(a.ttl.Seconds())})
	a.log.Info("signed in", "user", user)
	// A Strict cookie is not sent with a redirect that started on another
	// site, so continue via a page on this site.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Refresh", "0; url="+f.Next)
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Signed in</title><p>Signed in. <a href="`+html.EscapeString(f.Next)+`">Continue</a>.</p>`)
}

// start creates a session and returns the cookie's value.
func (a *Auth) start(user string, groups []string) (string, error) {
	id := randomToken()
	now := a.now()
	if a.store != nil {
		return id, a.store.SaveSession(sessionID(id), user, now.Add(a.ttl))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = session{user: user, groups: groups, expires: now.Add(a.ttl)}
	return id, nil
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	a.End(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// End signs the user out of the page.
func (a *Auth) End(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(a.cookie); err == nil {
		if a.store != nil {
			if err := a.store.DeleteSession(sessionID(ck.Value)); err != nil {
				a.log.Error("the session could not be ended", "error", err)
			}
		}
		a.mu.Lock()
		delete(a.sessions, ck.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: "", Path: "/", Secure: true, MaxAge: -1})
}

// StartSession signs in user, with the groups groups, directly; for tests
// and previews.
func (a *Auth) StartSession(user string, groups ...string) string {
	id, err := a.start(user, groups)
	if err != nil {
		a.log.Error("the session could not be saved", "user", user, "error", err)
	}
	return id
}
