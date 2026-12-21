package intranet

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

//go:embed static
var static embed.FS

var page = template.Must(template.New("intranet.html").Funcs(template.FuncMap{
	// host is an address without the scheme, the way people type it.
	"host": func(u string) string { _, h, _ := strings.Cut(u, "://"); return h },
}).ParseFS(static, "static/intranet.html"))

type server struct {
	guide    Guide
	admins   []string
	dir      directory
	settings *settingsStore
	docs     *docstore.Store
	auth     *weblogin.Auth
	log      *slog.Logger
}

func newServer(g Guide, admins []string, dir directory, settings *settingsStore, docs *docstore.Store, oidc *oidcclient.Client, log *slog.Logger) *server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &server{guide: g, admins: admins, dir: dir, settings: settings, docs: docs, auth: weblogin.New(oidc, nil, "ec_intranet", log), log: log}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	s.auth.Register(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /{$}", s.auth.Page(s.start))
	mux.HandleFunc("GET /api/contacts", s.auth.API(s.contacts))
	mux.HandleFunc("GET /documents/{id}", s.auth.Page(s.document))
	mux.HandleFunc("PUT /api/settings", s.auth.API(s.saveSettings))
	mux.HandleFunc("GET /intranet.js", asset("static/intranet.js", "text/javascript"))
	mux.HandleFunc("GET /style.css", asset("static/style.css", "text/css"))
	return mux
}

func asset(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		b, _ := static.ReadFile(name)
		weblogin.SecurityHeaders(w.Header())
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(b)
	}
}

func (s *server) isAdmin(r *http.Request) bool {
	return len(s.admins) > 0 && s.auth.InGroup(r, s.admins...)
}

func (s *server) start(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, struct {
		Guide
		User     string
		Admin    bool
		ChatTeam string
		Kinds    []documentKind
	}{s.guide, s.auth.User(r), s.isAdmin(r), s.settings.get().ChatTeam, documentKinds(s.docs.List())}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

// contactItem is a contact with the address of a chat with the person, when
// the team's name is known.
type contactItem struct {
	Contact
	Chat string `json:"chat,omitempty"`
}

func (s *server) contacts(w http.ResponseWriter, _ *http.Request, _ string) {
	cs, err := s.dir.Contacts()
	if err != nil {
		s.log.Error("the contact list could not be read", "error", err)
		weblogin.WriteJSON(w, http.StatusBadGateway, map[string]string{"error": "The contact list cannot be read right now. Try again in a while."})
		return
	}
	team := s.settings.get().ChatTeam
	out := make([]contactItem, 0, len(cs))
	for _, c := range cs {
		it := contactItem{Contact: c}
		if s.guide.Chat != "" && team != "" {
			it.Chat = s.guide.Chat + "/" + team + "/messages/@" + c.UID
		}
		out = append(out, it)
	}
	weblogin.WriteJSON(w, http.StatusOK, out)
}

func (s *server) saveSettings(w http.ResponseWriter, r *http.Request, user string) {
	if !s.isAdmin(r) {
		weblogin.WriteJSON(w, http.StatusForbidden, map[string]string{"error": "only administrators may change the settings"})
		return
	}
	var v Settings
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&v); err != nil {
		weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	v.ChatTeam = strings.ToLower(strings.TrimSpace(v.ChatTeam))
	if err := v.validate(); err != nil {
		weblogin.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.settings.set(v); err != nil {
		weblogin.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.log.Info("settings saved", "user", user, "chatTeam", v.ChatTeam)
	weblogin.WriteJSON(w, http.StatusOK, v)
}
