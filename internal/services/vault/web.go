package vault

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
)

//go:embed static
var static embed.FS

// sharedPrefix är där personalens delade lösenord ligger.
const sharedPrefix = "delat/"

const (
	webSessionTTL = 8 * time.Hour
	sessionCookie = "ec_valv"
	flowCookie    = "ec_valv_flow"
)

type webSession struct {
	user    string
	expires time.Time
}

type webFlow struct {
	oidcclient.Flow
	expires time.Time
}

// web är personalens sida för delade lösenord.
type web struct {
	store  *Store
	oidc   *oidcclient.Client
	groups []string
	log    *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]webSession
	flows    map[string]webFlow
}

func newWeb(store *Store, oidc *oidcclient.Client, groups []string, log *slog.Logger) *web {
	return &web{store: store, oidc: oidc, groups: groups, log: log, now: time.Now,
		sessions: map[string]webSession{}, flows: map[string]webFlow{}}
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (w *web) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", w.page("static/vault.html"))
	mux.HandleFunc("GET /vault.js", w.asset("static/vault.js", "text/javascript"))
	mux.HandleFunc("GET /style.css", w.asset("static/style.css", "text/css"))
	mux.HandleFunc("GET /login", w.login)
	mux.HandleFunc("GET /oidc/callback", w.callback)
	mux.HandleFunc("POST /logout", w.logout)
	mux.HandleFunc("GET /api/me", w.api(func(rw http.ResponseWriter, _ *http.Request, user string) {
		writeJSON(rw, http.StatusOK, map[string]string{"user": user})
	}))
	mux.HandleFunc("GET /api/delat", w.api(w.list))
	mux.HandleFunc("GET /api/delat/{name}", w.api(w.reveal))
	mux.HandleFunc("PUT /api/delat/{name}", w.api(w.save))
	mux.HandleFunc("DELETE /api/delat/{name}", w.api(w.remove))
	mux.HandleFunc("GET /api/generera", w.api(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		writeJSON(rw, http.StatusOK, map[string]string{"value": RandomSecret()})
	}))
}

func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

func (w *web) asset(name, ctype string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		b, _ := static.ReadFile(name)
		securityHeaders(rw.Header())
		rw.Header().Set("Content-Type", ctype)
		_, _ = rw.Write(b)
	}
}

func (w *web) page(name string) http.HandlerFunc {
	serve := w.asset(name, "text/html; charset=utf-8")
	return func(rw http.ResponseWriter, r *http.Request) {
		if w.user(r) == "" {
			http.Redirect(rw, r, "/login", http.StatusFound)
			return
		}
		rw.Header().Set("Cache-Control", "no-store")
		serve(rw, r)
	}
}

func (w *web) user(r *http.Request) string {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.sessions[ck.Value]
	if !ok || w.now().After(s.expires) {
		delete(w.sessions, ck.Value)
		return ""
	}
	return s.user
}

// api kräver inloggning, och för ändringar JSON från samma sajt.
func (w *web) api(fn func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		securityHeaders(rw.Header())
		user := w.user(r)
		if user == "" {
			writeJSON(rw, http.StatusUnauthorized, map[string]string{"error": "inte inloggad, ladda om sidan"})
			return
		}
		if r.Method != http.MethodGet {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
				writeJSON(rw, http.StatusForbidden, map[string]string{"error": "fel ursprung"})
				return
			}
			if r.Method == http.MethodPut && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeJSON(rw, http.StatusUnsupportedMediaType, map[string]string{"error": "JSON krävs"})
				return
			}
			if r.Method == http.MethodDelete && r.Header.Get("X-Valv") != "1" {
				writeJSON(rw, http.StatusForbidden, map[string]string{"error": "huvudet X-Valv saknas"})
				return
			}
		}
		fn(rw, r, user)
	}
}

func (w *web) login(rw http.ResponseWriter, r *http.Request) {
	if w.oidc == nil {
		http.Error(rw, "Identitetstjänsten är inte inställd för valvet.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	target, f, err := w.oidc.Start(ctx)
	if err != nil {
		w.log.Warn("identitetstjänsten svarar inte", "fel", err)
		http.Error(rw, "Identitetstjänsten svarar inte. Försök igen om en stund.", http.StatusBadGateway)
		return
	}
	id := randomToken()
	w.mu.Lock()
	now := w.now()
	for k, v := range w.flows {
		if now.After(v.expires) {
			delete(w.flows, k)
		}
	}
	w.flows[id] = webFlow{Flow: f, expires: now.Add(10 * time.Minute)}
	w.mu.Unlock()
	http.SetCookie(rw, &http.Cookie{Name: flowCookie, Value: id, Path: "/oidc/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(rw, r, target, http.StatusFound)
}

func (w *web) callback(rw http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) {
		securityHeaders(rw.Header())
		http.Error(rw, msg, code)
	}
	ck, err := r.Cookie(flowCookie)
	if err != nil {
		fail(http.StatusBadRequest, "Inloggningen har gått ut. Gå till startsidan och försök igen.")
		return
	}
	http.SetCookie(rw, &http.Cookie{Name: flowCookie, Value: "", Path: "/oidc/", MaxAge: -1})
	w.mu.Lock()
	f, ok := w.flows[ck.Value]
	delete(w.flows, ck.Value)
	w.mu.Unlock()
	if !ok || w.now().After(f.expires) || w.oidc == nil {
		fail(http.StatusBadRequest, "Inloggningen har gått ut. Gå till startsidan och försök igen.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	claims, err := w.oidc.Finish(ctx, f.Flow, r.URL.Query())
	if err != nil {
		w.log.Warn("inloggning i valvet misslyckades", "fel", err)
		fail(http.StatusForbidden, "Inloggningen misslyckades.")
		return
	}
	user := claims.String("preferred_username")
	if user == "" {
		user = claims.String("sub")
	}
	if len(w.groups) > 0 && !slices.ContainsFunc(claims.Strings("groups"), func(g string) bool { return slices.Contains(w.groups, g) }) {
		w.log.Warn("inloggning i valvet nekad, fel grupp", "användare", user)
		fail(http.StatusForbidden, "Ditt konto får inte använda valvet.")
		return
	}
	id := randomToken()
	w.mu.Lock()
	w.sessions[id] = webSession{user: user, expires: w.now().Add(webSessionTTL)}
	w.mu.Unlock()
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(webSessionTTL.Seconds())})
	w.log.Info("inloggad i valvet", "användare", user)
	// Strict-kakan skickas inte med en omdirigering från en annan sajt, så
	// gå vidare via en sida på den här sajten.
	securityHeaders(rw.Header())
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Refresh", "0; url=/")
	_, _ = io.WriteString(rw, `<!doctype html><meta charset="utf-8"><title>Valvet</title><p>Inloggad. <a href="/">Fortsätt till valvet</a>.</p>`)
}

func (w *web) logout(rw http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		w.mu.Lock()
		delete(w.sessions, ck.Value)
		w.mu.Unlock()
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	w.log.Info("utloggad ur valvet")
	rw.WriteHeader(http.StatusNoContent)
}

// sharedItem är en post i listan, utan värdet.
type sharedItem struct {
	Name      string    `json:"name"`
	Title     string    `json:"title"`
	Username  string    `json:"username,omitempty"`
	URL       string    `json:"url,omitempty"`
	Note      string    `json:"note,omitempty"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updatedBy"`
}

func (w *web) list(rw http.ResponseWriter, _ *http.Request, _ string) {
	items := []sharedItem{}
	for _, p := range w.store.List(sharedPrefix) {
		e, err := w.store.Get(p)
		if err != nil {
			continue
		}
		name := strings.TrimPrefix(p, sharedPrefix)
		title := e.Title
		if title == "" {
			title = name
		}
		items = append(items, sharedItem{Name: name, Title: title, Username: e.Username, URL: e.URL, Note: e.Note, Updated: e.Updated, UpdatedBy: e.UpdatedBy})
	}
	writeJSON(rw, http.StatusOK, items)
}

func sharedPath(name string) (string, bool) {
	p := sharedPrefix + name
	return p, !strings.Contains(name, "/") && ValidPath(p)
}

func (w *web) reveal(rw http.ResponseWriter, r *http.Request, user string) {
	p, ok := sharedPath(r.PathValue("name"))
	if !ok {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ogiltigt namn"})
		return
	}
	e, err := w.store.Get(p)
	if err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.log.Info("delat lösenord visat", "användare", user, "post", p)
	writeJSON(rw, http.StatusOK, map[string]string{"value": e.Value})
}

func (w *web) save(rw http.ResponseWriter, r *http.Request, user string) {
	p, ok := sharedPath(r.PathValue("name"))
	if !ok {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ogiltigt namn: använd a–z, 0–9 och bindestreck"})
		return
	}
	var b secretBody
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&b); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ogiltig JSON"})
		return
	}
	if b.Value == "" {
		// Tomt värde betyder "behåll det gamla" vid redigering.
		old, err := w.store.Get(p)
		if errors.Is(err, ErrNotFound) {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "lösenord saknas"})
			return
		}
		b.Value = old.Value
	}
	e := Entry{Title: strings.TrimSpace(b.Title), Value: b.Value, Username: b.Username, URL: b.URL, Note: b.Note,
		Updated: w.now().UTC(), UpdatedBy: user}
	if err := w.store.Put(p, e); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.log.Info("delat lösenord sparat", "användare", user, "post", p)
	writeJSON(rw, http.StatusOK, map[string]string{"name": r.PathValue("name")})
}

func (w *web) remove(rw http.ResponseWriter, r *http.Request, user string) {
	p, ok := sharedPath(r.PathValue("name"))
	if !ok {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ogiltigt namn"})
		return
	}
	if err := w.store.Delete(p); err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.log.Info("delat lösenord borttaget", "användare", user, "post", p)
	rw.WriteHeader(http.StatusNoContent)
}

