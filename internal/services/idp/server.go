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

// Server är identitetstjänstens HTTP-del.
type Server struct {
	cfg     Config
	base    string // sökvägen i Issuer, till exempel "" eller "/id"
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

// NewServer skapar servern. Signeringsnyckel och passkeys sparas i dataDir.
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
		cfg.Company = "Logga in"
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
	s.saml = &samlIdP{cert: cert, key: keys.key, sps: map[string]SAMLServiceProvider{}, pending: map[string]samlPending{}}
	for _, sp := range cfg.SAML {
		s.saml.sps[sp.EntityID] = sp
	}
	return s, nil
}

// Handler returnerar alla endpoints.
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

// authorize tar emot en app:s inloggningsbegäran. Fel i client_id eller
// redirect_uri visas för användaren; övriga fel skickas tillbaka till appen.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, ok := s.clients[q.Get("client_id")]
	if !ok {
		s.message(w, http.StatusBadRequest, "Okänd app", "Appen som skickade dig hit är inte registrerad hos identitetstjänsten.")
		return
	}
	redirect := q.Get("redirect_uri")
	if !c.allowsRedirect(redirect) {
		s.message(w, http.StatusBadRequest, "Felaktig adress", "Appen bad om att skicka dig tillbaka till en adress som inte är godkänd.")
		return
	}
	req := authRequest{ClientID: c.ID, RedirectURI: redirect, State: q.Get("state"), Nonce: q.Get("nonce"),
		Scope: q.Get("scope"), CodeChallenge: q.Get("code_challenge")}
	if c.GitLab && !hasScope(req.Scope, "openid") {
		req.Scope = "openid profile email groups"
	}
	switch {
	case q.Get("response_type") != "code":
		s.redirectError(w, r, req, "unsupported_response_type", "bara response_type=code stöds")
		return
	case !hasScope(req.Scope, "openid"):
		s.redirectError(w, r, req, "invalid_scope", "scope måste innehålla openid")
		return
	case req.CodeChallenge != "" && q.Get("code_challenge_method") != "S256":
		s.redirectError(w, r, req, "invalid_request", "bara code_challenge_method=S256 stöds")
		return
	case c.public() && req.CodeChallenge == "":
		s.redirectError(w, r, req, "invalid_request", "publika klienter måste använda PKCE")
		return
	}
	now := s.now()
	if ck, err := r.Cookie(sessionCookie); err == nil && q.Get("prompt") != "login" {
		if ss, ok := s.store.session(ck.Value, now); ok {
			if s.mustEnroll(ss.Identity.UID) {
				s.enrollPage(w, req, true)
				return
			}
			s.finish(w, r, req, ss.Identity, ss.AuthTime)
			return
		}
	}
	if q.Get("prompt") == "none" {
		s.redirectError(w, r, req, "login_required", "användaren är inte inloggad")
		return
	}
	s.loginPage(w, http.StatusOK, s.store.putRequest(req, now), c, q.Get("login_hint"), "")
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
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.message(w, http.StatusBadRequest, "Ogiltig begäran", "Försök logga in igen från appen.")
		return
	}
	now := s.now()
	req, ok := s.store.takeRequest(r.PostFormValue("req"), now)
	if !ok {
		s.message(w, http.StatusBadRequest, "Inloggningen har gått ut", "Gå tillbaka till appen och försök igen.")
		return
	}
	c := s.appFor(req)
	user := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	retry := func(code int, msg string) {
		s.loginPage(w, code, s.store.putRequest(req, now), c, user, msg)
	}
	if s.store.locked(user, now) {
		retry(http.StatusTooManyRequests, "För många misslyckade försök. Vänta några minuter och försök igen.")
		return
	}
	id, err := s.dir.Authenticate(user, r.PostFormValue("password"))
	if errors.Is(err, ErrBadCredentials) {
		s.store.fail(user, now)
		s.log.Warn("misslyckad inloggning", "användare", user, "app", c.ID)
		retry(http.StatusUnauthorized, "Fel användarnamn eller lösenord.")
		return
	}
	if err != nil {
		s.log.Error("katalogen svarar inte", "fel", err)
		retry(http.StatusServiceUnavailable, "Katalogen svarar inte just nu. Försök igen om en stund.")
		return
	}
	s.store.succeed(user)
	has := len(s.passkeys.list(id.UID)) > 0
	if s.cfg.RequirePasskeys && has {
		retry(http.StatusUnauthorized, "Logga in med din passkey i stället för lösenord.")
		return
	}
	s.startSession(w, id, now, false)
	s.log.Info("inloggad med lösenord", "användare", id.UID, "app", c.ID)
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

// mustEnroll säger om användaren måste skapa en passkey innan den kommer vidare.
func (s *Server) mustEnroll(uid string) bool {
	return s.cfg.RequirePasskeys && len(s.passkeys.list(uid)) == 0
}

// continueURL är adressen som tar användaren vidare efter registrering:
// samma begäran igen, som nu går direkt tack vare sessionen.
func (s *Server) continueURL(req authRequest) string {
	if req.SAML != "" {
		return s.base + "/saml/sso?pending=" + url.QueryEscape(req.SAML)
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

// finish skickar användaren tillbaka till appen med en kod.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, req authRequest, id Identity, authTime time.Time) {
	loc, err := s.codeLocation(req, id, authTime)
	if err != nil {
		s.message(w, http.StatusForbidden, "Ingen behörighet", "Ditt konto har inte tillgång till "+s.appFor(req).Name+". Kontakta IT.")
		return
	}
	http.Redirect(w, r, loc, http.StatusFound)
}

// appFor ger appen som inloggningen gäller, även för SAML-appar.
func (s *Server) appFor(req authRequest) Client {
	if req.SAML != "" {
		s.saml.mu.Lock()
		p := s.saml.pending[req.SAML]
		s.saml.mu.Unlock()
		return Client{ID: "saml:" + p.sp.EntityID, Name: p.sp.Name, Groups: p.sp.Groups}
	}
	return s.clients[req.ClientID]
}

var errForbidden = errors.New("användaren saknar behörighet till appen")

// codeLocation utfärdar en kod och ger adressen tillbaka till appen.
func (s *Server) codeLocation(req authRequest, id Identity, authTime time.Time) (string, error) {
	if req.SAML != "" {
		// SAML-svaret skapas när användaren kommer tillbaka med sessionen.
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
		s.tokenFail(w, tokenError{http.StatusBadRequest, "invalid_request", "kunde inte läsa formuläret"})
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
		return nil, &tokenError{http.StatusBadRequest, "unsupported_grant_type", "bara authorization_code stöds"}
	}
	clientID, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 2.3.1: värdena är formulärkodade i Basic-huvudet.
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	c, ok := s.clients[clientID]
	if !ok || (!c.public() && !c.checkSecret(secret)) {
		return nil, &tokenError{http.StatusUnauthorized, "invalid_client", "okänd klient eller fel hemlighet"}
	}
	now := s.now()
	g, ok := s.store.takeCode(r.PostFormValue("code"), now)
	if !ok || g.ClientID != c.ID || g.RedirectURI != r.PostFormValue("redirect_uri") {
		return nil, &tokenError{http.StatusBadRequest, "invalid_grant", "koden är ogiltig, redan använd eller har gått ut"}
	}
	if g.CodeChallenge != "" {
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.CodeChallenge {
			return nil, &tokenError{http.StatusBadRequest, "invalid_grant", "code_verifier stämmer inte"}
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
	// Åtkomsttoken bär användarens uppgifter, så userinfo behöver varken
	// katalogen eller något tillstånd.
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

// claims är användarens uppgifter utifrån scope.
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
		c["email_verified"] = true // adresserna läggs in av IT, inte av användaren
	}
	if hasScope(scope, "groups") {
		c["groups"] = id.Groups
	}
	return c
}

// accessClaims kontrollerar åtkomsttoken i Authorization-huvudet.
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

// gitlabUser svarar som GitLabs /api/v4/user, för appar som loggar in
// som mot GitLab. id är ett stabilt tal härlett ur användarnamnet.
func (s *Server) gitlabUser(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.accessClaims(w, r)
	if !ok {
		return
	}
	cid, _ := claims["client_id"].(string)
	if c, ok := s.clients[cid]; !ok || !c.GitLab {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "appen använder inte GitLab-gränssnittet"})
		return
	}
	uid, _ := claims["sub"].(string)
	sum := sha256.Sum256([]byte("gitlab-id:" + uid))
	id := int64(binary.BigEndian.Uint64(sum[:8]) >> 16) // 48 bitar, alltid positivt
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "username": uid, "login": uid, "email": gitlabEmail(claims, s.cfg.MailDomain), "name": claims["name"], "state": "active",
	})
}

// gitlabEmail ger användarens e-postadress. Appar som loggar in som mot
// GitLab (Mattermost) vägrar användare utan adress, så den som saknar en i
// katalogen får användarnamn@domän.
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
	s.message(w, http.StatusOK, "Utloggad", "Du är utloggad. Du kan stänga fönstret.")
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
