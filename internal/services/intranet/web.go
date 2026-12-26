package intranet

import (
	"bytes"
	"embed"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

//go:embed static
var static embed.FS

var page = template.Must(template.New("intranet.html").ParseFS(static, "static/intranet.html"))

type server struct {
	guide Guide
	dir   directory
	docs  *docstore.Store
	auth  *weblogin.Auth
	log   *slog.Logger
}

func newServer(g Guide, dir directory, docs *docstore.Store, oidc *oidcclient.Client, log *slog.Logger) *server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &server{guide: g, dir: dir, docs: docs, auth: weblogin.New(oidc, nil, "ec_intranet", log), log: log}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	s.auth.Register(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /{$}", s.auth.Page(s.start))
	mux.HandleFunc("GET /api/contacts", s.auth.API(s.contacts))
	mux.HandleFunc("GET /documents/{id}", s.auth.Page(s.document))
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

func (s *server) start(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, struct {
		Guide
		User  string
		Kinds []documentKind
	}{s.guide, s.auth.User(r), documentKinds(s.docs.List())}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

// contactItem is a contact with the address of a chat with the person.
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
	out := make([]contactItem, 0, len(cs))
	for _, c := range cs {
		it := contactItem{Contact: c}
		if s.guide.Chat != "" {
			it.Chat = s.guide.Chat + "/people/" + url.PathEscape(c.UID)
		}
		out = append(out, it)
	}
	weblogin.WriteJSON(w, http.StatusOK, out)
}
