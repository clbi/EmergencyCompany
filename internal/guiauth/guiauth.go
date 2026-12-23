// Package guiauth protects the conductor's GUI. Before the identity service
// exists, the technician signs in with a code shown on the conductor's screen.
// Once the identity service is running the technician can sign in with their
// company account instead, if the account is in the administrators group. The
// code always works as a fallback for whoever stands at the machine.
//
// The kiosk that shows the GUI on the conductor's own screen signs in with a key
// that only root and the kiosk service can read, and only from the machine itself.
// Whoever stands at the screen can already see the code, so it gives no new access.
package guiauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
)

//go:embed login.html
var files embed.FS

var loginTmpl = template.Must(template.ParseFS(files, "login.html"))

const (
	cookieName = "ec_dirigent"
	flowCookie = "ec_dirigent_oidc"
	sessionTTL = 12 * time.Hour
	// The kiosk on the conductor's screen should not have to sign in again during a
	// rebuild.
	kioskTTL = 30 * 24 * time.Hour
	// KioskKeyFile is the file in stateDir with the kiosk's key.
	KioskKeyFile = "kiosk-nyckel"
	// Lockout against guessing the code.
	maxFailures   = 10
	failureWindow = 5 * time.Minute
)

// OIDCSettings are the settings for sign-in via the identity service.
// The plan writes them when the identity service is deployed.
type OIDCSettings struct {
	oidcclient.Config
	// AdminGroup is the group allowed to use the conductor.
	AdminGroup string `json:"adminGroup"`
	// CAPEM is the CA that issued the identity service's certificate.
	CAPEM string `json:"caPEM,omitempty"`
	// Hosts are addresses for names the conductor's own DNS does not know,
	// for example the identity service in the new network.
	Hosts map[string]string `json:"hosts,omitempty"`
}

// Auth is the sign-in.
type Auth struct {
	code     string
	kioskKey string
	oidcPath string
	log      *slog.Logger
	now      func() time.Time

	mu       sync.Mutex
	sessions map[string]session
	flows    map[string]flow
	failures []time.Time
	client   *oidcclient.Client
	clientOf string // the oidc.json content the client was created from
}

type session struct {
	user    string
	expires time.Time
}

type flow struct {
	oidcclient.Flow
	next    string
	expires time.Time
}

// New reads or creates the sign-in code in stateDir.
func New(stateDir string, log *slog.Logger) (*Auth, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	code, err := loadOrCreateCode(filepath.Join(stateDir, "gui-kod"))
	if err != nil {
		return nil, err
	}
	kioskKey, err := loadOrCreateKioskKey(filepath.Join(stateDir, KioskKeyFile))
	if err != nil {
		return nil, err
	}
	return &Auth{code: code, kioskKey: kioskKey, oidcPath: filepath.Join(stateDir, "oidc.json"), log: log, now: time.Now,
		sessions: map[string]session{}, flows: map[string]flow{}}, nil
}

func loadOrCreateCode(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) == 8 {
		return strings.TrimSpace(string(b)), nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	code := fmt.Sprintf("%08d", n.Int64())
	return code, os.WriteFile(path, []byte(code+"\n"), 0o600)
}

func loadOrCreateKioskKey(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
		return strings.TrimSpace(string(b)), nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(b)
	return key, os.WriteFile(path, []byte(key+"\n"), 0o600)
}

// Code is the code shown on the screen, grouped to be easy to read.
func (a *Auth) Code() string { return a.code[:4] + " " + a.code[4:] }

// SaveOIDC saves the settings for sign-in via the identity service.
func SaveOIDC(stateDir string, s OIDCSettings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(stateDir, "oidc.json")
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// oidc returns the client and adminGroup if the identity service is configured.
func (a *Auth) oidc() (*oidcclient.Client, string, error) {
	b, err := os.ReadFile(a.oidcPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var s OIDCSettings
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == nil || a.clientOf != string(b) {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.CAPEM != "" {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM([]byte(s.CAPEM))
			tc.RootCAs = pool
		}
		d := &net.Dialer{Timeout: 10 * time.Second}
		hosts := s.Hosts
		tr := &http.Transport{TLSClientConfig: tc, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, p, err := net.SplitHostPort(addr); err == nil && hosts[h] != "" {
				addr = net.JoinHostPort(hosts[h], p)
			}
			return d.DialContext(ctx, network, addr)
		}}
		a.client = oidcclient.New(s.Config, &http.Client{Timeout: 15 * time.Second, Transport: tr})
		a.clientOf = string(b)
	}
	return a.client, s.AdminGroup, nil
}

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// User returns the signed-in user, or "" if none.
func (a *Auth) User(r *http.Request) string {
	ck, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[ck.Value]
	if !ok || a.now().After(s.expires) {
		delete(a.sessions, ck.Value)
		return ""
	}
	return s.user
}

func (a *Auth) startSession(w http.ResponseWriter, user string) {
	a.startSessionTTL(w, user, sessionTTL)
}

func (a *Auth) startSessionTTL(w http.ResponseWriter, user string, ttl time.Duration) {
	id := randomID()
	a.mu.Lock()
	now := a.now()
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = session{user: user, expires: now.Add(ttl)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ttl.Seconds())})
}

// Wrap protects h. The sign-in pages, the stylesheet and its font are open.
func (a *Auth) Wrap(h http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.loginCode)
	mux.HandleFunc("GET /login/kiosk", a.loginKiosk)
	mux.HandleFunc("GET /logout", a.logout)
	mux.HandleFunc("GET /oidc/start", a.oidcStart)
	mux.HandleFunc("GET /oidc/callback", a.oidcCallback)
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		u := a.User(r)
		if u == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"user": u})
	})
	mux.Handle("GET /style.css", h)
	mux.Handle("GET /archivo.woff2", h)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.User(r) != "" {
			h.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in, reload the page"})
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
	}))
	return mux
}

// safeNext only allows local paths as the target after sign-in.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	return next
}

func (a *Auth) loginPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, http.StatusOK, safeNext(r.URL.Query().Get("next")), r.URL.Query().Get("fel"))
}

func (a *Auth) render(w http.ResponseWriter, code int, next, errMsg string) {
	client, _, err := a.oidc()
	if err != nil {
		a.log.Warn("cannot read the settings for the identity service", "error", err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(code)
	_ = loginTmpl.Execute(w, map[string]any{"Next": next, "Error": errMsg, "OIDC": client != nil})
}

func (a *Auth) locked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var recent []time.Time
	for _, t := range a.failures {
		if now.Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	a.failures = recent
	return len(recent) >= maxFailures
}

func (a *Auth) loginCode(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	_ = r.ParseForm()
	next := safeNext(r.PostFormValue("next"))
	if a.locked() {
		a.render(w, http.StatusTooManyRequests, next, "Too many wrong attempts. Wait a few minutes.")
		return
	}
	code := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, r.PostFormValue("code"))
	if subtle.ConstantTimeCompare([]byte(code), []byte(a.code)) != 1 {
		a.mu.Lock()
		a.failures = append(a.failures, a.now())
		a.mu.Unlock()
		a.log.Warn("wrong sign-in code for the GUI", "from", r.RemoteAddr)
		a.render(w, http.StatusUnauthorized, next, "Wrong code. The code is shown on the conductor's screen.")
		return
	}
	a.startSession(w, "technician at the conductor")
	a.log.Info("signed in to the GUI with a code", "from", r.RemoteAddr)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// loginKiosk signs in the kiosk on the conductor's own screen.
func (a *Auth) loginKiosk(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	key := r.URL.Query().Get("nyckel")
	if ip == nil || !ip.IsLoopback() || a.locked() ||
		subtle.ConstantTimeCompare([]byte(key), []byte(a.kioskKey)) != 1 {
		a.mu.Lock()
		a.failures = append(a.failures, a.now())
		a.mu.Unlock()
		a.log.Warn("denied kiosk sign-in", "from", r.RemoteAddr)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.startSessionTTL(w, "conductor screen", kioskTTL)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, ck.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *Auth) oidcStart(w http.ResponseWriter, r *http.Request) {
	client, _, err := a.oidc()
	if client == nil || err != nil {
		http.Redirect(w, r, "/login?fel="+url.QueryEscape("The identity service is not installed yet."), http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	target, f, err := client.Start(ctx)
	if err != nil {
		a.log.Warn("the identity service is not responding", "error", err)
		http.Redirect(w, r, "/login?fel="+url.QueryEscape("The identity service is not responding. Sign in with the code."), http.StatusSeeOther)
		return
	}
	id := randomID()
	a.mu.Lock()
	now := a.now()
	for k, v := range a.flows {
		if now.After(v.expires) {
			delete(a.flows, k)
		}
	}
	a.flows[id] = flow{Flow: f, next: safeNext(r.URL.Query().Get("next")), expires: now.Add(10 * time.Minute)}
	a.mu.Unlock()
	// Lax, because the return from the identity service is a navigation from another site.
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: id, Path: "/oidc/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *Auth) oidcCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		http.Redirect(w, r, "/login?fel="+url.QueryEscape(msg), http.StatusSeeOther)
	}
	ck, err := r.Cookie(flowCookie)
	if err != nil {
		fail("The sign-in has expired, try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: "", Path: "/oidc/", MaxAge: -1})
	a.mu.Lock()
	f, ok := a.flows[ck.Value]
	delete(a.flows, ck.Value)
	a.mu.Unlock()
	if !ok || a.now().After(f.expires) {
		fail("The sign-in has expired, try again.")
		return
	}
	client, group, err := a.oidc()
	if client == nil || err != nil {
		fail("The identity service is not installed.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	claims, err := client.Finish(ctx, f.Flow, r.URL.Query())
	if err != nil {
		a.log.Warn("sign-in via the identity service failed", "error", err)
		fail("The sign-in failed: " + err.Error())
		return
	}
	user := claims.String("preferred_username")
	if user == "" {
		user = claims.String("sub")
	}
	member := false
	for _, g := range claims.Strings("groups") {
		if g == group {
			member = true
		}
	}
	if !member {
		a.log.Warn("sign-in denied, not an administrator", "user", user)
		fail(fmt.Sprintf("The account %s is not in the group %s and may not use the conductor.", user, group))
		return
	}
	a.startSession(w, user)
	a.log.Info("signed in to the GUI via the identity service", "user", user)
	http.Redirect(w, r, f.next, http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
