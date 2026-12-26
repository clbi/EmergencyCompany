package idp

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed static
var static embed.FS

var templates = template.Must(template.ParseFS(static, "static/*.html"))

const (
	sessionCookie = "ec_idp_session"
	sessionTTL    = 10 * time.Hour
	tokenTTL      = time.Hour
)

// Server is the identity service's HTTP part.
type Server struct {
	cfg     Config
	base    string // the path in Issuer, for example "" or "/id"
	dir     Directory
	keys    *signer
	store   *store
	clients map[string]Client
	log     *slog.Logger
	now     func() time.Time

	wa       *webauthn.WebAuthn
	passkeys *passkeyStore
	saml     *samlIdP
}

// NewServer creates the server. The signing key and passkeys are stored in dataDir.
func NewServer(cfg Config, dir Directory, dataDir string, log *slog.Logger) (*Server, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	keys, err := loadOrCreateKey(filepath.Join(dataDir, "signing.key"))
	if err != nil {
		return nil, err
	}
	pk, err := openPasskeys(filepath.Join(dataDir, "passkeys.json"))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	u, _ := url.Parse(cfg.Issuer)
	if cfg.Company == "" {
		cfg.Company = "Sign in"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: cfg.Company,
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
	})
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, base: strings.TrimSuffix(u.Path, "/"), dir: dir, keys: keys, store: newStore(),
		clients: map[string]Client{}, log: log, now: time.Now, wa: wa, passkeys: pk}
	for _, c := range cfg.Clients {
		s.clients[c.ID] = c
	}
	cert, err := loadOrCreateSAMLCert(filepath.Join(dataDir, "saml.crt"), keys.key, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	s.saml = &samlIdP{cert: cert, key: keys.key, sps: map[string]SAMLServiceProvider{}}
	for _, sp := range cfg.SAML {
		s.saml.sps[sp.EntityID] = sp
	}
	return s, nil
}

// Handler returns all endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	b := s.base
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET "+b+"/static/", http.StripPrefix(b+"/static/", http.FileServerFS(sub)))
	mux.HandleFunc("GET "+b+"/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET "+b+"/jwks", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, s.keys.jwks()) })
	mux.HandleFunc("GET "+b+"/authorize", s.authorize)
	mux.HandleFunc("POST "+b+"/login", s.login)
	mux.HandleFunc("POST "+b+"/token", s.token)
	mux.HandleFunc("GET "+b+"/userinfo", s.userinfo)
	mux.HandleFunc("POST "+b+"/userinfo", s.userinfo)
	mux.HandleFunc("GET "+b+"/api/v4/user", s.gitlabUser)
	mux.HandleFunc("GET "+b+"/logout", s.logout)
	mux.HandleFunc("GET "+b+"/konto", s.account)
	// The service's root goes to the account page, where the user signs in
	// and creates passkeys; people type https://id.<domain> by hand.
	mux.HandleFunc("GET "+b+"/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, b+"/konto", http.StatusFound)
	})
	mux.HandleFunc("POST "+b+"/passkey/login/begin", s.passkeyLoginBegin)
	mux.HandleFunc("POST "+b+"/passkey/login/finish", s.passkeyLoginFinish)
	mux.HandleFunc("POST "+b+"/passkey/register/begin", s.passkeyRegisterBegin)
	mux.HandleFunc("POST "+b+"/passkey/register/finish", s.passkeyRegisterFinish)
	mux.HandleFunc("POST "+b+"/passkey/delete", s.passkeyDelete)
	mux.HandleFunc("GET "+b+"/saml/metadata", s.samlMetadataHandler)
	mux.HandleFunc("GET "+b+"/saml/sso", s.samlSSO)
	mux.HandleFunc("POST "+b+"/saml/sso", s.samlSSO)
	return securityHeaders(mux)
}

func (s *Server) discovery(w http.ResponseWriter, _ *http.Request) {
	i := s.cfg.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                i,
		"authorization_endpoint":                i + "/authorize",
		"token_endpoint":                        i + "/token",
		"userinfo_endpoint":                     i + "/userinfo",
		"jwks_uri":                              i + "/jwks",
		"end_session_endpoint":                  i + "/logout",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported": []string{"sub", "name", "given_name", "family_name", "preferred_username",
			"email", "email_verified", "groups"},
	})
}

// authorize receives an app's sign-in request. Errors in client_id or
// redirect_uri are shown to the user; other errors are sent back to the app.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, ok := s.clients[q.Get("client_id")]
	if !ok {
		s.message(w, http.StatusBadRequest, "Unknown app", "The app that sent you here is not registered with the identity service.")
		return
	}
	redirect := q.Get("redirect_uri")
	if !c.allowsRedirect(redirect) {
		s.message(w, http.StatusBadRequest, "Invalid address", "The app asked to send you back to an address that is not approved.")
		return
	}
	req := authRequest{ClientID: c.ID, RedirectURI: redirect, State: q.Get("state"), Nonce: q.Get("nonce"),
		Scope: q.Get("scope"), CodeChallenge: q.Get("code_challenge")}
	if c.GitLab && !hasScope(req.Scope, "openid") {
		req.Scope = "openid profile email groups"
	}
	if len(req.RedirectURI)+len(req.State)+len(req.Nonce)+len(req.Scope)+len(req.CodeChallenge) > maxRequest || !utf8.ValidString(req.State+req.Nonce) {
		s.message(w, http.StatusBadRequest, "Invalid request", "The app sent too much, or something that is not text, with the sign-in.")
		return
	}
	switch {
	case q.Get("response_type") != "code":
		s.redirectError(w, r, req, "unsupported_response_type", "only response_type=code is supported")
		return
	case !hasScope(req.Scope, "openid"):
		s.redirectError(w, r, req, "invalid_scope", "scope must contain openid")
		return
	case req.CodeChallenge != "" && q.Get("code_challenge_method") != "S256":
		s.redirectError(w, r, req, "invalid_request", "only code_challenge_method=S256 is supported")
		return
	case c.public() && req.CodeChallenge == "":
		s.redirectError(w, r, req, "invalid_request", "public clients must use PKCE")
		return
	}
	now := s.now()
	if q.Get("prompt") != "login" {
		ss, ok, err := s.currentSession(r)
		switch {
		case err != nil && q.Get("prompt") == "none":
			s.log.Error("the directory is not responding", "error", err)
			s.redirectError(w, r, req, "temporarily_unavailable", "the directory is not responding")
			return
		case err != nil:
			s.directoryDown(w, err)
			return
		case ok && s.mustEnroll(ss.Identity):
			s.enrollPage(w, req, true)
			return
		case ok:
			s.finish(w, r, req, ss.Identity, ss.AuthTime)
			return
		}
	}
	if q.Get("prompt") == "none" {
		s.redirectError(w, r, req, "login_required", "the user is not signed in")
		return
	}
	s.loginPage(w, http.StatusOK, s.store.sealRequest(req, now), c, q.Get("login_hint"), "")
}

// currentSession is the browser's session. The directory is asked each time, so
// that a session ends when the account is removed or disabled, also if someone
// else gets the same username, and so that the groups are the current ones. An
// error means that the directory does not answer.
func (s *Server) currentSession(r *http.Request) (session, bool, error) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false, nil
	}
	ss, ok := s.store.session(ck.Value, s.now())
	if !ok {
		return session{}, false, nil
	}
	id, err := s.dir.Lookup(ss.Identity.UID)
	if errors.Is(err, ErrNoUser) || (err == nil && id.Number != ss.Identity.Number) {
		s.store.deleteSession(ck.Value)
		s.log.Warn("session ended, the account is removed or disabled", "user", ss.Identity.UID)
		return session{}, false, nil
	}
	if err != nil {
		return session{}, false, err
	}
	ss.Identity = id
	return ss, true, nil
}

const directoryDownMsg = "The directory is not responding right now. Try again in a while."

func (s *Server) directoryDown(w http.ResponseWriter, err error) {
	s.log.Error("the directory is not responding", "error", err)
	s.message(w, http.StatusServiceUnavailable, "Sign-in is not working right now", directoryDownMsg)
}

func (s *Server) loginPage(w http.ResponseWriter, code int, reqID string, c Client, user, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = templates.ExecuteTemplate(w, "login.html", map[string]string{
		"Base": s.base, "Company": s.cfg.Company, "App": c.Name, "Request": reqID, "Username": user, "Error": errMsg,
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		s.message(w, http.StatusBadRequest, "Invalid request", "Try signing in again from the app.")
		return
	}
	now := s.now()
	req, ok := s.store.openRequest(r.PostFormValue("req"), now)
	if !ok {
		s.message(w, http.StatusBadRequest, "The sign-in has expired", "Go back to the app and try again.")
		return
	}
	c := s.appFor(req)
	user, valid := username(r.PostFormValue("username"))
	retry := func(code int, msg string) {
		s.loginPage(w, code, s.store.sealRequest(req, now), c, user, msg)
	}
	if !valid {
		if len(user) > 64 {
			user = user[:64]
		}
		s.log.Warn("failed sign-in", "user", user, "app", c.ID)
		retry(http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	if s.store.locked(user, now) {
		retry(http.StatusTooManyRequests, "Too many failed attempts. Wait a few minutes and try again.")
		return
	}
	id, err := s.dir.Authenticate(user, r.PostFormValue("password"))
	if errors.Is(err, ErrBadCredentials) {
		s.store.fail(user, now)
		s.log.Warn("failed sign-in", "user", user, "app", c.ID)
		retry(http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	if err != nil {
		s.log.Error("the directory is not responding", "error", err)
		retry(http.StatusServiceUnavailable, directoryDownMsg)
		return
	}
	s.store.succeed(user)
	has := len(s.passkeys.list(id)) > 0
	if s.cfg.RequirePasskeys && has {
		retry(http.StatusUnauthorized, "Sign in with your passkey instead of a password.")
		return
	}
	s.startSession(w, id, now, false)
	s.log.Info("signed in with password", "user", id.UID, "app", c.ID)
	if !has {
		s.enrollPage(w, req, s.cfg.RequirePasskeys)
		return
	}
	s.finish(w, r, req, id, now)
}

func (s *Server) startSession(w http.ResponseWriter, id Identity, now time.Time, passkey bool) {
	sid := s.store.putSession(id, now, sessionTTL, passkey)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: sid, Path: s.base + "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(sessionTTL.Seconds())})
}

// mustEnroll says whether the user must create a passkey before going on.
func (s *Server) mustEnroll(id Identity) bool {
	return s.cfg.RequirePasskeys && len(s.passkeys.list(id)) == 0
}

// continueURL is the address that takes the user on after registration:
// the same request again, which now goes straight through thanks to the session.
func (s *Server) continueURL(req authRequest) string {
	if req.SAML != nil {
		return s.base + "/saml/sso?pending=" + s.store.seal("saml", req.SAML)
	}
	if req.ClientID == "" {
		return s.base + "/konto"
	}
	v := url.Values{"response_type": {"code"}, "client_id": {req.ClientID}, "redirect_uri": {req.RedirectURI}, "scope": {req.Scope}}
	for k, val := range map[string]string{"state": req.State, "nonce": req.Nonce, "code_challenge": req.CodeChallenge} {
		if val != "" {
			v.Set(k, val)
		}
	}
	if req.CodeChallenge != "" {
		v.Set("code_challenge_method", "S256")
	}
	return s.base + "/authorize?" + v.Encode()
}

func (s *Server) enrollPage(w http.ResponseWriter, req authRequest, required bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = templates.ExecuteTemplate(w, "enroll.html", map[string]any{
		"Base": s.base, "Company": s.cfg.Company, "Continue": s.continueURL(req), "Required": required,
	})
}

// finish sends the user back to the app with a code.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, req authRequest, id Identity, authTime time.Time) {
	loc, err := s.codeLocation(req, id, authTime)
	if err != nil {
		s.message(w, http.StatusForbidden, "Access denied", "Your account does not have access to "+s.appFor(req).Name+". Contact IT.")
		return
	}
	http.Redirect(w, r, loc, http.StatusFound)
}

// appFor gives the app the sign-in is for, also for SAML apps.
func (s *Server) appFor(req authRequest) Client {
	if req.SAML != nil {
		sp := s.saml.sps[req.SAML.SP]
		return Client{ID: "saml:" + sp.EntityID, Name: sp.Name, Groups: sp.Groups}
	}
	return s.clients[req.ClientID]
}

var errForbidden = errors.New("the user has no access to the app")

// codeLocation issues a code and gives the address back to the app.
func (s *Server) codeLocation(req authRequest, id Identity, authTime time.Time) (string, error) {
	if req.SAML != nil {
		// The SAML response is created when the user comes back with the session.
		if !s.appFor(req).allows(id.Groups) {
			return "", errForbidden
		}
		return s.continueURL(req), nil
	}
	if req.ClientID == "" {
		return s.base + "/konto", nil
	}
	c := s.clients[req.ClientID]
	if !c.allows(id.Groups) {
		return "", errForbidden
	}
	code := s.store.putCode(grant{authRequest: req, Identity: id, AuthTime: authTime}, s.now())
	v := url.Values{"code": {code}}
	if req.State != "" {
		v.Set("state", req.State)
	}
	return addQuery(req.RedirectURI, v), nil
}

func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, req authRequest, code, desc string) {
	v := url.Values{"error": {code}, "error_description": {desc}}
	if req.State != "" {
		v.Set("state", req.State)
	}
	http.Redirect(w, r, addQuery(req.RedirectURI, v), http.StatusFound)
}

func addQuery(uri string, v url.Values) string {
	if strings.Contains(uri, "?") {
		return uri + "&" + v.Encode()
	}
	return uri + "?" + v.Encode()
}

func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

type tokenError struct {
	code   int
	err    string
	detail string
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.tokenFail(w, tokenError{http.StatusBadRequest, "invalid_request", "could not read the form"})
		return
	}
	resp, terr := s.exchange(r)
	if terr != nil {
		s.tokenFail(w, *terr)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) tokenFail(w http.ResponseWriter, e tokenError) {
	if e.code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="idp"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, e.code, map[string]string{"error": e.err, "error_description": e.detail})
}

func (s *Server) exchange(r *http.Request) (map[string]any, *tokenError) {
	if r.PostFormValue("grant_type") != "authorization_code" {
		return nil, &tokenError{http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported"}
	}
	clientID, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 2.3.1: the values are form-encoded in the Basic header.
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	c, ok := s.clients[clientID]
	if !ok || (!c.public() && !c.checkSecret(secret)) {
		return nil, &tokenError{http.StatusUnauthorized, "invalid_client", "unknown client or wrong secret"}
	}
	now := s.now()
	g, ok := s.store.takeCode(r.PostFormValue("code"), now)
	if !ok || g.ClientID != c.ID || g.RedirectURI != r.PostFormValue("redirect_uri") {
		return nil, &tokenError{http.StatusBadRequest, "invalid_grant", "the code is invalid, already used or expired"}
	}
	if g.CodeChallenge != "" {
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.CodeChallenge {
			return nil, &tokenError{http.StatusBadRequest, "invalid_grant", "code_verifier does not match"}
		}
	}
	claims := s.claims(g.Identity, g.Scope)
	idClaims := map[string]any{"iss": s.cfg.Issuer, "aud": c.ID, "iat": now.Unix(), "exp": now.Add(tokenTTL).Unix(),
		"auth_time": g.AuthTime.Unix(), "azp": c.ID}
	if g.Nonce != "" {
		idClaims["nonce"] = g.Nonce
	}
	for k, v := range claims {
		idClaims[k] = v
	}
	idToken, err := s.keys.sign(idClaims)
	if err != nil {
		return nil, &tokenError{http.StatusInternalServerError, "server_error", err.Error()}
	}
	// The access token carries the user's details, so userinfo needs neither the
	// directory nor any state.
	accessClaims := map[string]any{"iss": s.cfg.Issuer, "aud": s.cfg.Issuer + "/userinfo",
		"client_id": c.ID, "scope": g.Scope, "iat": now.Unix(), "exp": now.Add(tokenTTL).Unix(), "jti": randomID()}
	for k, v := range claims {
		accessClaims[k] = v
	}
	access, err := s.keys.sign(accessClaims)
	if err != nil {
		return nil, &tokenError{http.StatusInternalServerError, "server_error", err.Error()}
	}
	return map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(tokenTTL.Seconds()),
		"id_token": idToken, "scope": g.Scope}, nil
}

// claims are the user's details based on scope.
func (s *Server) claims(id Identity, scope string) map[string]any {
	c := map[string]any{"sub": id.UID}
	if hasScope(scope, "profile") {
		c["name"] = id.Name
		c["given_name"] = id.GivenName
		c["family_name"] = id.Surname
		c["preferred_username"] = id.UID
	}
	if hasScope(scope, "email") && id.Mail != "" {
		c["email"] = id.Mail
		c["email_verified"] = true // the addresses are entered by IT, not by the user
	}
	if hasScope(scope, "groups") {
		c["groups"] = id.Groups
	}
	return c
}

// accessClaims checks the access token in the Authorization header.
func (s *Server) accessClaims(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return nil, false
	}
	claims, err := s.keys.verify(strings.TrimSpace(tok), s.now())
	if err != nil || claims["aud"] != s.cfg.Issuer+"/userinfo" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return nil, false
	}
	return claims, true
}

// gitlabUser answers like GitLab's /api/v4/user, for apps that sign in as
// against GitLab. id is a stable number derived from the username.
func (s *Server) gitlabUser(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.accessClaims(w, r)
	if !ok {
		return
	}
	cid, _ := claims["client_id"].(string)
	if c, ok := s.clients[cid]; !ok || !c.GitLab {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the app does not use the GitLab interface"})
		return
	}
	uid, _ := claims["sub"].(string)
	sum := sha256.Sum256([]byte("gitlab-id:" + uid))
	id := int64(binary.BigEndian.Uint64(sum[:8]) >> 16) // 48 bitar, alltid positivt
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "username": uid, "login": uid, "email": gitlabEmail(claims, s.cfg.MailDomain), "name": claims["name"], "state": "active",
	})
}

// gitlabEmail gives the user's e-mail address. Apps that sign in as against
// GitLab (Mattermost) refuse users without an address, so those without one
// in the directory get username@domain.
func gitlabEmail(claims map[string]any, domain string) string {
	if e, _ := claims["email"].(string); e != "" {
		return e
	}
	uid, _ := claims["sub"].(string)
	if uid == "" || domain == "" {
		return ""
	}
	return uid + "@" + domain
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.accessClaims(w, r)
	if !ok {
		return
	}
	out := map[string]any{}
	for _, k := range []string{"sub", "name", "given_name", "family_name", "preferred_username", "email", "email_verified", "groups"} {
		if v, ok := claims[k]; ok {
			out[k] = v
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		s.store.deleteSession(ck.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: s.base + "/", MaxAge: -1, HttpOnly: true, Secure: true})
	if target := r.URL.Query().Get("post_logout_redirect_uri"); target != "" {
		for _, c := range s.clients {
			if c.allowsRedirect(target) {
				http.Redirect(w, r, target, http.StatusFound)
				return
			}
		}
	}
	s.message(w, http.StatusOK, "Signed out", "You are signed out. You can close the window.")
}

func (s *Server) message(w http.ResponseWriter, code int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_ = templates.ExecuteTemplate(w, "message.html", map[string]string{"Base": s.base, "Title": title, "Message": msg})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
