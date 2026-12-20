package idp

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// jsonPost kontrollerar att en begäran är JSON. Webbläsare kan inte skicka
// JSON till en annan sajt utan CORS, så det skyddar mot CSRF.
func jsonPost(w http.ResponseWriter, r *http.Request) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type måste vara application/json"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	return true
}

func (s *Server) currentSession(r *http.Request) (session, bool) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	return s.store.session(ck.Value, s.now())
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	var body struct {
		Req string `json:"req"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !s.store.hasRequest(body.Req, s.now()) {
		fail(w, http.StatusBadRequest, "Inloggningen har gått ut. Gå tillbaka till appen och försök igen.")
		return
	}
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := s.store.putCeremony(ceremony{data: *data, req: body.Req}, s.now())
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	now := s.now()
	cer, ok := s.store.takeCeremony(r.URL.Query().Get("ceremony"), now)
	if !ok {
		fail(w, http.StatusBadRequest, "Inloggningen har gått ut, försök igen.")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "Ogiltigt svar från passkeyn.")
		return
	}
	var uid string
	cred, err := s.wa.ValidateDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		u, wu, ok := s.passkeys.byHandle(handle)
		if !ok {
			return nil, errors.New("okänd passkey")
		}
		uid = u
		return wu, nil
	}, cer.data, parsed)
	if err != nil {
		s.log.Warn("misslyckad inloggning med passkey", "fel", err)
		fail(w, http.StatusUnauthorized, "Passkeyn känns inte igen. Logga in med lösenord och skapa en ny.")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.log.Error("passkeyns räknare gick bakåt, möjlig kopia", "användare", uid)
		fail(w, http.StatusUnauthorized, "Passkeyn kunde inte godkännas. Kontakta IT.")
		return
	}
	id, err := s.dir.Lookup(uid)
	if errors.Is(err, ErrNoUser) {
		fail(w, http.StatusForbidden, "Kontot är avstängt.")
		return
	}
	if err != nil {
		s.log.Error("katalogen svarar inte", "fel", err)
		fail(w, http.StatusServiceUnavailable, "Katalogen svarar inte just nu. Försök igen om en stund.")
		return
	}
	if err := s.passkeys.used(uid, *cred, now); err != nil {
		s.log.Warn("kunde inte spara passkey", "fel", err)
	}
	req, ok := s.store.takeRequest(cer.req, now)
	if !ok {
		fail(w, http.StatusBadRequest, "Inloggningen har gått ut. Gå tillbaka till appen och försök igen.")
		return
	}
	loc, err := s.codeLocation(req, id, now)
	if err != nil {
		fail(w, http.StatusForbidden, "Ditt konto har inte tillgång till "+s.clients[req.ClientID].Name+".")
		return
	}
	s.startSession(w, id, now)
	s.log.Info("inloggad med passkey", "användare", uid, "app", req.ClientID)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": loc})
}

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	ss, ok := s.currentSession(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "Du är inte inloggad.")
		return
	}
	user := s.passkeys.webauthnUser(ss.Identity)
	var exclude []protocol.CredentialDescriptor
	for _, c := range user.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := s.store.putCeremony(ceremony{data: *data, uid: ss.Identity.UID}, s.now())
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	now := s.now()
	ss, ok := s.currentSession(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "Du är inte inloggad.")
		return
	}
	cer, ok := s.store.takeCeremony(r.URL.Query().Get("ceremony"), now)
	if !ok || cer.uid != ss.Identity.UID {
		fail(w, http.StatusBadRequest, "Registreringen har gått ut, försök igen.")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "Ogiltigt svar från passkeyn.")
		return
	}
	cred, err := s.wa.CreateCredential(s.passkeys.webauthnUser(ss.Identity), cer.data, parsed)
	if err != nil {
		s.log.Warn("passkey kunde inte registreras", "användare", ss.Identity.UID, "fel", err)
		fail(w, http.StatusBadRequest, "Passkeyn kunde inte registreras.")
		return
	}
	if err := s.passkeys.add(ss.Identity.UID, *cred, deviceName(r.URL.Query().Get("name"), now), now); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("passkey registrerad", "användare", ss.Identity.UID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func deviceName(n string, now time.Time) string {
	n = strings.TrimSpace(n)
	if n == "" || !utf8.ValidString(n) {
		return "Passkey " + now.Format("2006-01-02")
	}
	if len([]rune(n)) > 60 {
		n = string([]rune(n)[:60])
	}
	return n
}

func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	ss, ok := s.currentSession(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "Du är inte inloggad.")
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, "Ogiltig begäran.")
		return
	}
	if s.cfg.RequirePasskeys && len(s.passkeys.list(ss.Identity.UID)) <= 1 {
		fail(w, http.StatusConflict, "Du måste ha minst en passkey. Lägg till en ny innan du tar bort den här.")
		return
	}
	removed, err := s.passkeys.remove(ss.Identity.UID, body.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		fail(w, http.StatusNotFound, "Passkeyn finns inte.")
		return
	}
	s.log.Info("passkey borttagen", "användare", ss.Identity.UID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// account är sidan där användaren ser och hanterar sina passkeys.
func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	ss, ok := s.currentSession(r)
	if !ok {
		req := s.store.putRequest(authRequest{}, s.now())
		s.loginPage(w, http.StatusOK, req, Client{Name: "ditt konto"}, "", "")
		return
	}
	type row struct {
		ID, Name, Created, LastUsed string
	}
	var rows []row
	for _, p := range s.passkeys.list(ss.Identity.UID) {
		lu := "aldrig"
		if !p.LastUsed.IsZero() {
			lu = p.LastUsed.Local().Format("2006-01-02 15:04")
		}
		rows = append(rows, row{p.ID(), p.Name, p.Created.Local().Format("2006-01-02"), lu})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = templates.ExecuteTemplate(w, "account.html", map[string]any{
		"Base": s.base, "Company": s.cfg.Company, "User": ss.Identity, "Passkeys": rows,
		"CanDelete": !s.cfg.RequirePasskeys || len(rows) > 1,
	})
}
