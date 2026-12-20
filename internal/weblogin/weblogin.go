// Package weblogin är inloggning via identitetstjänsten (OpenID Connect)
// för tjänsternas egna webbsidor, t.ex. valvet och VPN-sidan. Sessionerna
// ligger i minnet; efter en omstart loggar man in igen, vilket med
// identitetstjänstens egen session sker utan frågor.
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

// Auth hanterar inloggningen för en webbsida.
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

// New skapar inloggningen. oidc kan vara nil; då går det inte att logga in.
// groups begränsar, om angivet, vilka grupper som får logga in. cookie är
// sessionskakans namn och bör vara unikt per tjänst.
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

// SecurityHeaders sätter de huvuden alla sidor ska ha.
func SecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

// WriteJSON skriver ett JSON-svar som inte får cachas.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Register lägger till /login, /oidc/callback, /logout och /api/me.
func (a *Auth) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /oidc/callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /api/me", a.API(func(w http.ResponseWriter, _ *http.Request, user string) {
		WriteJSON(w, http.StatusOK, map[string]string{"user": user})
	}))
}

// User returnerar inloggad användare, eller "".
func (a *Auth) User(r *http.Request) string {
	s, _ := a.current(r)
	return s.user
}

// InGroup säger om den inloggade användaren är med i någon av groups,
// enligt identitetstjänsten vid inloggningen.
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

// Page skickar den som inte är inloggad till /login.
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

// API kräver inloggning, och för ändringar att anropet kommer från samma
// sajt: JSON för PUT och POST, och huvudet X-Requested-With för DELETE.
func (a *Auth) API(fn func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		SecurityHeaders(w.Header())
		user := a.User(r)
		if user == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "inte inloggad, ladda om sidan"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
				WriteJSON(w, http.StatusForbidden, map[string]string{"error": "fel ursprung"})
				return
			}
			if r.Header.Get("X-Requested-With") == "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				WriteJSON(w, http.StatusForbidden, map[string]string{"error": "anropet måste komma från sidan"})
				return
			}
		}
		fn(w, r, user)
	}
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	SecurityHeaders(w.Header())
	if a.oidc == nil {
		http.Error(w, "Identitetstjänsten är inte inställd för den här sidan.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	target, f, err := a.oidc.Start(ctx)
	if err != nil {
		a.log.Warn("identitetstjänsten svarar inte", "fel", err)
		http.Error(w, "Identitetstjänsten svarar inte. Försök igen om en stund.", http.StatusBadGateway)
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
	// Lax, eftersom återkomsten från identitetstjänsten kommer från en annan sajt.
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: id, Path: "/oidc/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(flowTTL.Seconds())})
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	SecurityHeaders(w.Header())
	fail := func(code int, msg string) { http.Error(w, msg, code) }
	ck, err := r.Cookie(a.cookie + "_flow")
	if err != nil {
		fail(http.StatusBadRequest, "Inloggningen har gått ut. Gå till startsidan och försök igen.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie + "_flow", Value: "", Path: "/oidc/", MaxAge: -1})
	a.mu.Lock()
	f, ok := a.flows[ck.Value]
	delete(a.flows, ck.Value)
	a.mu.Unlock()
	if !ok || a.now().After(f.expires) || a.oidc == nil {
		fail(http.StatusBadRequest, "Inloggningen har gått ut. Gå till startsidan och försök igen.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	claims, err := a.oidc.Finish(ctx, f.Flow, r.URL.Query())
	if err != nil {
		a.log.Warn("inloggning misslyckades", "fel", err)
		fail(http.StatusForbidden, "Inloggningen misslyckades.")
		return
	}
	user := claims.String("preferred_username")
	if user == "" {
		user = claims.String("sub")
	}
	if len(a.groups) > 0 && !slices.ContainsFunc(claims.Strings("groups"), func(g string) bool { return slices.Contains(a.groups, g) }) {
		a.log.Warn("inloggning nekad, fel grupp", "användare", user)
		fail(http.StatusForbidden, "Ditt konto får inte använda den här sidan.")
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
	a.log.Info("inloggad", "användare", user)
	// En Strict-kaka skickas inte med en omdirigering som började på en
	// annan sajt, så gå vidare via en sida på den här sajten.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Refresh", "0; url=/")
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Inloggad</title><p>Inloggad. <a href="/">Fortsätt</a>.</p>`)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(a.cookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, ck.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: "", Path: "/", MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

// StartSession loggar in user, med grupperna groups, direkt; för tester
// och förhandsvisningar.
func (a *Auth) StartSession(user string, groups ...string) string {
	id := randomToken()
	a.mu.Lock()
	a.sessions[id] = session{user: user, groups: groups, expires: a.now().Add(sessionTTL)}
	a.mu.Unlock()
	return id
}
