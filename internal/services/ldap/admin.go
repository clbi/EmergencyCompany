package ldap

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
)

// AdminHandler är admin-API:t som dirigenten använder för att ändra katalogen.
// Det ska bara nås över ömsesidig TLS.
func AdminHandler(d *Directory, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/users", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, d.Users())
	})
	mux.HandleFunc("GET /v1/users/{uid}", func(w http.ResponseWriter, r *http.Request) {
		u, err := d.User(r.PathValue("uid"))
		reply(w, u, err)
	})
	mux.HandleFunc("PUT /v1/users/{uid}", func(w http.ResponseWriter, r *http.Request) {
		var u User
		if !decode(w, r, &u) {
			return
		}
		u.UID = r.PathValue("uid")
		u.PasswordHash = ""
		out, err := d.PutUser(u)
		if err == nil {
			log.Info("användare sparad", "uid", out.UID)
		}
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/users/{uid}", func(w http.ResponseWriter, r *http.Request) {
		err := d.DeleteUser(r.PathValue("uid"))
		if err == nil {
			log.Info("användare borttagen", "uid", r.PathValue("uid"))
		}
		reply(w, nil, err)
	})
	mux.HandleFunc("PUT /v1/users/{uid}/password", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
		}
		if !decode(w, r, &body) {
			return
		}
		err := d.SetPassword(r.PathValue("uid"), body.Password)
		if err == nil {
			log.Info("lösenord satt", "uid", r.PathValue("uid"))
		}
		reply(w, nil, err)
	})
	mux.HandleFunc("GET /v1/groups", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, d.Groups())
	})
	mux.HandleFunc("PUT /v1/groups/{cn}", func(w http.ResponseWriter, r *http.Request) {
		var g Group
		if !decode(w, r, &g) {
			return
		}
		g.CN = r.PathValue("cn")
		out, err := d.PutGroup(g)
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/groups/{cn}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.DeleteGroup(r.PathValue("cn")))
	})
	return mux
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltig JSON: " + err.Error()})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrBadRequest):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	case v == nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
