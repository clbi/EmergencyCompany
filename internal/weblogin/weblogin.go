// Package weblogin is sign-in via the identity service (OpenID Connect)
// for the services' own web pages, e.g. the vault and the VPN page. The
// sessions are kept in memory; after a restart you sign in again, which with
// the identity service's own session happens without questions.
package weblogin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
)

const (
	sessionTTL = 8 * time.Hour
	flowTTL    = 10 * time.Minute
)

type session struct {
	user    string
	groups  []string
	expires time.Time
}

type flow struct {
	oidcclient.Flow
	expires time.Time
}

// Auth handles the sign-in for a web page.
type Auth struct {
	oidc   *oidcclient.Client
	groups []string
	cookie string
	log    *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]session
	flows    map[string]flow
}

// New creates the sign-in. oidc may be nil; then signing in is not possible.
// groups, if set, limits which groups may sign in. cookie is the session
// cookie's name and should be unique per service.
func New(oidc *oidcclient.Client, groups []string, cookie string, log *slog.Logger) *Auth {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Auth{oidc: oidc, groups: groups, cookie: cookie, log: log, now: time.Now,
		sessions: map[string]session{}, flows: map[string]flow{}}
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
			http.Redirect(w, r, "/login", http.StatusFound)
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
	id := randomToken()
	a.mu.Lock()
	now := a.now()
	for k, v := range a.flows {
		if now.After(v.expires) {
			delete(a.flows, k)
		}
	}
	a.flows[id] = flow{Flow: f, expires: now.Add(flowTTL)}
	a.mu.Unlock()
	// Lax, because the return from the identity service comes from another site.
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: id, Path: "/oidc/", HttpOnly: true, Secure: true,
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
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: "", Path: "/oidc/", MaxAge: -1})
	a.mu.Lock()
	f, ok := a.flows[ck.Value]
	delete(a.flows, ck.Value)
	a.mu.Unlock()
	if !ok || a.now().After(f.expires) || a.oidc == nil {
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
	id := randomToken()
	a.mu.Lock()
	now := a.now()
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = session{user: user, groups: claims.Strings("groups"), expires: now.Add(sessionTTL)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: id, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	a.log.Info("signed in", "user", user)
	// A Strict cookie is not sent with a redirect that started on another
	// site, so continue via a page on this site.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Refresh", "0; url=/")
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Signed in</title><p>Signed in. <a href="/">Continue</a>.</p>`)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	a.End(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// End signs the user out of the page.
func (a *Auth) End(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(a.cookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, ck.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: "", Path: "/", MaxAge: -1})
}

// StartSession signs in user, with the groups groups, directly; for tests
// and previews.
func (a *Auth) StartSession(user string, groups ...string) string {
	id := randomToken()
	a.mu.Lock()
	a.sessions[id] = session{user: user, groups: groups, expires: a.now().Add(sessionTTL)}
	a.mu.Unlock()
	return id
}
