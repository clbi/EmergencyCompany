package vault

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Access ger ett klientcertifikat (identifierat med CN) rätt till sökvägar.
type Access struct {
	CN string `json:"cn"`
	// Prefixes är sökvägsprefix, t.ex. "tjanster/radius/". "" ger allt.
	Prefixes []string `json:"prefixes"`
	Write    bool     `json:"write,omitempty"`
}

func (a Access) allows(path string, write bool) bool {
	if write && !a.Write {
		return false
	}
	for _, p := range a.Prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// secretBody är JSON-kroppen i API:t.
type secretBody struct {
	Title    string `json:"title,omitempty"`
	Value    string `json:"value"`
	Username string `json:"username,omitempty"`
	URL      string `json:"url,omitempty"`
	Note     string `json:"note,omitempty"`
	// Generate skapar ett slumpat värde om hemligheten saknas.
	Generate bool `json:"generate,omitempty"`
}

type api struct {
	store  *Store
	access map[string]Access
	log    *slog.Logger
}

// caller returnerar klientcertifikatets behörighet.
func (a *api) caller(r *http.Request) (string, *Access) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return "", nil
	}
	cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if acc, ok := a.access[cn]; ok {
		return cn, &acc
	}
	return cn, nil
}

func (a *api) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/secrets/{path...}", a.get)
	mux.HandleFunc("PUT /v1/secrets/{path...}", a.put)
	mux.HandleFunc("DELETE /v1/secrets/{path...}", a.del)
	mux.HandleFunc("GET /v1/list", a.list)
}

func (a *api) check(w http.ResponseWriter, r *http.Request, path string, write bool) (string, bool) {
	cn, acc := a.caller(r)
	switch {
	case cn == "":
		http.Error(w, "klientcertifikat krävs", http.StatusUnauthorized)
		return "", false
	case acc == nil || !acc.allows(path, write):
		a.log.Warn("valvet nekade åtkomst", "klient", cn, "sökväg", path, "skriv", write)
		http.Error(w, "ingen behörighet", http.StatusForbidden)
		return "", false
	}
	return cn, true
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	path := r.PathValue("path")
	cn, ok := a.check(w, r, path, false)
	if !ok {
		return
	}
	e, err := a.store.Get(path)
	if errors.Is(err, ErrNotFound) {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	a.log.Info("hemlighet läst", "klient", cn, "sökväg", path)
	writeJSON(w, http.StatusOK, e)
}

func (a *api) put(w http.ResponseWriter, r *http.Request) {
	path := r.PathValue("path")
	cn, ok := a.check(w, r, path, true)
	if !ok {
		return
	}
	var b secretBody
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&b); err != nil {
		http.Error(w, "ogiltig JSON", http.StatusBadRequest)
		return
	}
	if b.Generate {
		e, created, err := a.store.Generate(path, cn)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if created {
			a.log.Info("hemlighet skapad", "klient", cn, "sökväg", path)
		}
		writeJSON(w, http.StatusOK, e)
		return
	}
	if b.Value == "" {
		http.Error(w, "value saknas", http.StatusBadRequest)
		return
	}
	e := Entry{Title: b.Title, Value: b.Value, Username: b.Username, URL: b.URL, Note: b.Note, Updated: time.Now().UTC(), UpdatedBy: cn}
	if err := a.store.Put(path, e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.log.Info("hemlighet sparad", "klient", cn, "sökväg", path)
	writeJSON(w, http.StatusOK, e)
}

func (a *api) del(w http.ResponseWriter, r *http.Request) {
	path := r.PathValue("path")
	cn, ok := a.check(w, r, path, true)
	if !ok {
		return
	}
	if err := a.store.Delete(path); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	a.log.Info("hemlighet borttagen", "klient", cn, "sökväg", path)
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	if _, ok := a.check(w, r, prefix, false); !ok {
		return
	}
	paths := a.store.List(prefix)
	if paths == nil {
		paths = []string{}
	}
	writeJSON(w, http.StatusOK, paths)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
