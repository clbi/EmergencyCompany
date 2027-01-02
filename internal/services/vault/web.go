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

// sharedPrefix is where the staff's shared passwords are.
const sharedPrefix = "delat/"

// servicePrefix is where the services' passwords are. Administrators can
// read them on the page, but not change them.
const servicePrefix = "tjanster/"

// web is the staff page for shared passwords.
type web struct {
	store  *Store
	auth   *weblogin.Auth
	admins []string
	log    *slog.Logger
	now    func() time.Time
}

func newWeb(store *Store, oidc *oidcclient.Client, groups, admins []string, log *slog.Logger) *web {
	return &web{store: store, auth: weblogin.New(oidc, groups, "ec_vault", log), admins: admins, log: log, now: time.Now}
}

func (w *web) isAdmin(r *http.Request) bool {
	return len(w.admins) > 0 && w.auth.InGroup(r, w.admins...)
}

func (w *web) register(mux *http.ServeMux) {
	w.auth.Register(mux)
	// Says whether the user is an administrator, so the page can show the services' passwords.
	mux.HandleFunc("GET /api/behorighet", w.auth.API(func(rw http.ResponseWriter, r *http.Request, user string) {
		writeJSON(rw, http.StatusOK, map[string]any{"user": user, "admin": w.isAdmin(r)})
	}))
	mux.HandleFunc("GET /api/tjanster", w.auth.API(w.admin(w.listServices)))
	mux.HandleFunc("GET /api/tjanster/{path...}", w.auth.API(w.admin(w.revealService)))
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

// sharedItem is an entry in the list, without the value.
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
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "invalid name"})
		return
	}
	e, err := w.store.Get(p)
	if err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.log.Info("shared password shown", "user", user, "entry", p)
	writeJSON(rw, http.StatusOK, map[string]string{"value": e.Value})
}

func (w *web) save(rw http.ResponseWriter, r *http.Request, user string) {
	p, ok := sharedPath(r.PathValue("name"))
	if !ok {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "invalid name: use a–z, 0–9 and hyphens"})
		return
	}
	var b secretBody
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&b); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if b.Value == "" {
		// An empty value means "keep the old one" when editing.
		old, err := w.store.Get(p)
		if errors.Is(err, ErrNotFound) {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "password missing"})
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
	w.log.Info("shared password saved", "user", user, "entry", p)
	writeJSON(rw, http.StatusOK, map[string]string{"name": r.PathValue("name")})
}

func (w *web) remove(rw http.ResponseWriter, r *http.Request, user string) {
	p, ok := sharedPath(r.PathValue("name"))
	if !ok {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "invalid name"})
		return
	}
	if err := w.store.Delete(p); err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.log.Info("shared password deleted", "user", user, "entry", p)
	rw.WriteHeader(http.StatusNoContent)
}

// admin only lets administrators through.
func (w *web) admin(fn func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(rw http.ResponseWriter, r *http.Request, user string) {
		if !w.isAdmin(r) {
			writeJSON(rw, http.StatusForbidden, map[string]string{"error": "only administrators may see the services' passwords"})
			return
		}
		fn(rw, r, user)
	}
}

// listServices shows the services' passwords, without values.
func (w *web) listServices(rw http.ResponseWriter, _ *http.Request, _ string) {
	items := []sharedItem{}
	for _, p := range w.store.List(servicePrefix) {
		e, err := w.store.Get(p)
		if err != nil || p == servicePrefix+"dirigent/kontroll" {
			continue
		}
		name := strings.TrimPrefix(p, servicePrefix)
		title := e.Title
		if title == "" {
			title = name
		}
		items = append(items, sharedItem{Name: name, Title: title, Username: e.Username, URL: e.URL, Note: e.Note, Updated: e.Updated, UpdatedBy: e.UpdatedBy})
	}
	writeJSON(rw, http.StatusOK, items)
}

func (w *web) revealService(rw http.ResponseWriter, r *http.Request, user string) {
	p := servicePrefix + r.PathValue("path")
	if !ValidPath(p) {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "invalid name"})
		return
	}
	e, err := w.store.Get(p)
	if err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.log.Warn("service password shown", "user", user, "entry", p)
	writeJSON(rw, http.StatusOK, map[string]string{"value": e.Value})
}
