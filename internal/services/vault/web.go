package vault

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

//go:embed static
var static embed.FS

// sharedPrefix är där personalens delade lösenord ligger.
const sharedPrefix = "delat/"

// web är personalens sida för delade lösenord.
type web struct {
	store *Store
	auth  *weblogin.Auth
	log   *slog.Logger
	now   func() time.Time
}

func newWeb(store *Store, oidc *oidcclient.Client, groups []string, log *slog.Logger) *web {
	return &web{store: store, auth: weblogin.New(oidc, groups, "ec_valv", log), log: log, now: time.Now}
}

func (w *web) register(mux *http.ServeMux) {
	w.auth.Register(mux)
	mux.HandleFunc("GET /{$}", w.auth.Page(asset("static/vault.html", "text/html; charset=utf-8")))
	mux.HandleFunc("GET /vault.js", asset("static/vault.js", "text/javascript"))
	mux.HandleFunc("GET /style.css", asset("static/style.css", "text/css"))
	mux.HandleFunc("GET /api/delat", w.auth.API(w.list))
	mux.HandleFunc("GET /api/delat/{name}", w.auth.API(w.reveal))
	mux.HandleFunc("PUT /api/delat/{name}", w.auth.API(w.save))
	mux.HandleFunc("DELETE /api/delat/{name}", w.auth.API(w.remove))
	mux.HandleFunc("GET /api/generera", w.auth.API(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		writeJSON(rw, http.StatusOK, map[string]string{"value": RandomSecret()})
	}))
}

func asset(name, ctype string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		b, _ := static.ReadFile(name)
		weblogin.SecurityHeaders(rw.Header())
		rw.Header().Set("Content-Type", ctype)
		_, _ = rw.Write(b)
	}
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

