package ldap

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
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
	// Synk för Samba AD: NT-hashar och nya lösenord. Bara för synkklienter.
	// Med ?losenord=nej lämnas inga klartextlösenord ut och de väntande
	// sparas åt Samba AD (för filservern, ADR 0013).
	mux.HandleFunc("GET /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if !syncClient(d, r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "bara för synkklienter"})
			return
		}
		if r.URL.Query().Get("losenord") == "nej" {
			writeJSON(w, http.StatusOK, d.SyncHashes())
			return
		}
		writeJSON(w, http.StatusOK, d.Sync())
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
		before := map[string]bool{}
		for _, old := range d.Groups() {
			if strings.EqualFold(old.CN, g.CN) {
				for _, m := range old.Members {
					before[m] = true
				}
			}
		}
		out, err := d.PutGroup(g)
		if err == nil {
			// Ändrade gruppmedlemskap loggas var för sig, så att socd kan
			// larma på till exempel nya administratörer.
			after := map[string]bool{}
			for _, m := range out.Members {
				after[m] = true
				if !before[m] {
					log.Info("lagd till i grupp", "grupp", out.CN, "uid", m, "av", caller(r))
				}
			}
			for m := range before {
				if !after[m] {
					log.Info("borttagen ur grupp", "grupp", out.CN, "uid", m, "av", caller(r))
				}
			}
		}
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/groups/{cn}", func(w http.ResponseWriter, r *http.Request) {
		err := d.DeleteGroup(r.PathValue("cn"))
		if err == nil {
			log.Info("grupp borttagen", "grupp", r.PathValue("cn"), "av", caller(r))
		}
		reply(w, nil, err)
	})
	// Synkklienter får bara läsa synken, inte ändra katalogen.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if syncClient(d, r) && r.URL.Path != "/v1/sync" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "synkklienter får bara läsa /v1/sync"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// caller är namnet i klientcertifikatet, för loggen.
func caller(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "okänd"
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// syncClient säger om anropet kommer från en synkklient (klientcertifikatets
// namn finns i SyncClients).
func syncClient(d *Directory, r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName
	for _, c := range d.SyncClients {
		if c == cn {
			return true
		}
	}
	return false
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
