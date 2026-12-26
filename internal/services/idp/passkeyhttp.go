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

// jsonPost checks that a request is JSON. Browsers cannot send JSON to
// another site without CORS, so this protects against CSRF.
func jsonPost(w http.ResponseWriter, r *http.Request) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	return true
}

// apiSession is currentSession for the JSON calls. It answers the request
// itself if there is no session.
func (s *Server) apiSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	ss, ok, err := s.currentSession(r)
	if err != nil {
		s.log.Error("the directory is not responding", "error", err)
		fail(w, http.StatusServiceUnavailable, directoryDownMsg)
		return session{}, false
	}
	if !ok {
		fail(w, http.StatusUnauthorized, "You are not signed in.")
	}
	return ss, ok
}

// passkeyResponse is the browser's response to a ceremony.
type passkeyResponse struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
	Name       string          `json:"name"` // at registration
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
	err := json.NewDecoder(r.Body).Decode(&body)
	req, ok := s.store.openRequest(body.Req, s.now())
	if err != nil || !ok {
		fail(w, http.StatusBadRequest, "The sign-in has expired. Go back to the app and try again.")
		return
	}
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := s.store.sealCeremony(ceremony{Data: *data, Request: &req}, s.now())
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	now := s.now()
	var body passkeyResponse
	err := json.NewDecoder(r.Body).Decode(&body)
	cer, ok := s.store.openCeremony(body.Ceremony, now)
	if err != nil || !ok || cer.Request == nil {
		fail(w, http.StatusBadRequest, "The sign-in has expired, try again.")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		fail(w, http.StatusBadRequest, "Invalid response from the passkey.")
		return
	}
	var user *waUser
	cred, err := s.wa.ValidateDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		u, ok := s.passkeys.byHandle(handle)
		if !ok {
			return nil, errors.New("unknown passkey")
		}
		user = u
		return u, nil
	}, cer.Data, parsed)
	unknown := func(err error) {
		s.log.Warn("failed sign-in with passkey", "error", err)
		fail(w, http.StatusUnauthorized, "The passkey is not recognised. Sign in with your password and create a new one.")
	}
	if err != nil {
		unknown(err)
		return
	}
	if !s.store.spend(cer, now) {
		fail(w, http.StatusBadRequest, "The sign-in has expired, try again.")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.log.Error("passkey counter went backwards, possible copy", "user", user.uid)
		fail(w, http.StatusUnauthorized, "The passkey could not be approved. Contact IT.")
		return
	}
	id, err := s.dir.Lookup(user.uid)
	if errors.Is(err, ErrNoUser) {
		fail(w, http.StatusForbidden, "The account is disabled.")
		return
	}
	if err != nil {
		s.log.Error("the directory is not responding", "error", err)
		fail(w, http.StatusServiceUnavailable, directoryDownMsg)
		return
	}
	if id.Number != user.number {
		unknown(errors.New("the passkey belongs to an earlier account with the username " + user.uid))
		return
	}
	if err := s.passkeys.used(id, *cred, now); err != nil {
		s.log.Warn("could not save passkey", "error", err)
	}
	req := *cer.Request
	loc, err := s.codeLocation(req, id, now)
	if err != nil {
		fail(w, http.StatusForbidden, "Your account does not have access to "+s.appFor(req).Name+".")
		return
	}
	s.startSession(w, id, now, true)
	s.log.Info("signed in with passkey", "user", id.UID, "app", req.ClientID)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": loc})
}

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	ss, ok := s.apiSession(w, r)
	if !ok {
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
	id := s.store.sealCeremony(ceremony{Data: *data, UID: ss.Identity.UID}, s.now())
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !jsonPost(w, r) {
		return
	}
	now := s.now()
	ss, ok := s.apiSession(w, r)
	if !ok {
		return
	}
	var body passkeyResponse
	err := json.NewDecoder(r.Body).Decode(&body)
	cer, ok := s.store.openCeremony(body.Ceremony, now)
	if err != nil || !ok || cer.UID != ss.Identity.UID {
		fail(w, http.StatusBadRequest, "The registration has expired, try again.")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		fail(w, http.StatusBadRequest, "Invalid response from the passkey.")
		return
	}
	cred, err := s.wa.CreateCredential(s.passkeys.webauthnUser(ss.Identity), cer.Data, parsed)
	if err != nil {
		s.log.Warn("passkey could not be registered", "user", ss.Identity.UID, "error", err)
		fail(w, http.StatusBadRequest, "The passkey could not be registered.")
		return
	}
	if !s.store.spend(cer, now) {
		fail(w, http.StatusBadRequest, "The registration has expired, try again.")
		return
	}
	if err := s.passkeys.add(ss.Identity, *cred, deviceName(body.Name, now), now); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("passkey registered", "user", ss.Identity.UID)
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
	ss, ok := s.apiSession(w, r)
	if !ok {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	if s.cfg.RequirePasskeys && len(s.passkeys.list(ss.Identity)) <= 1 {
		fail(w, http.StatusConflict, "You must have at least one passkey. Add a new one before removing this one.")
		return
	}
	removed, err := s.passkeys.remove(ss.Identity, body.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		fail(w, http.StatusNotFound, "The passkey does not exist.")
		return
	}
	s.log.Info("passkey removed", "user", ss.Identity.UID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// account is the page where the user sees and manages their passkeys.
func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	ss, ok, err := s.currentSession(r)
	if err != nil {
		s.directoryDown(w, err)
		return
	}
	if !ok {
		req := s.store.sealRequest(authRequest{}, s.now())
		s.loginPage(w, http.StatusOK, req, Client{Name: "your account"}, "", "")
		return
	}
	type row struct {
		ID, Name, Created, LastUsed string
	}
	var rows []row
	for _, p := range s.passkeys.list(ss.Identity) {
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
