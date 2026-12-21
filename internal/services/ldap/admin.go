package ldap

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// AdminHandler is the admin API the conductor uses to change the directory.
// It should only be reached over mutual TLS.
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
			log.Info("user saved", "uid", out.UID)
		}
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/users/{uid}", func(w http.ResponseWriter, r *http.Request) {
		err := d.DeleteUser(r.PathValue("uid"))
		if err == nil {
			log.Info("user deleted", "uid", r.PathValue("uid"))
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
			log.Info("password set", "uid", r.PathValue("uid"))
		}
		reply(w, nil, err)
	})
	// Sync for Samba AD: NT hashes and new passwords. Only for sync clients.
	// With ?losenord=nej no plain-text passwords are handed out and the pending ones
	// are kept for Samba AD (for the file server, ADR 0013).
	mux.HandleFunc("GET /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if !syncClient(d, r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only for sync clients"})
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
			// Changed group memberships are logged one by one, so that socd can
			// alert on for example new administrators.
			after := map[string]bool{}
			for _, m := range out.Members {
				after[m] = true
				if !before[m] {
					log.Info("added to group", "group", out.CN, "uid", m, "by", caller(r))
				}
			}
			for m := range before {
				if !after[m] {
					log.Info("removed from group", "group", out.CN, "uid", m, "by", caller(r))
				}
			}
		}
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/groups/{cn}", func(w http.ResponseWriter, r *http.Request) {
		err := d.DeleteGroup(r.PathValue("cn"))
		if err == nil {
			log.Info("group deleted", "group", r.PathValue("cn"), "by", caller(r))
		}
		reply(w, nil, err)
	})
	// Sync clients may only read the sync, not change the directory.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if syncClient(d, r) && r.URL.Path != "/v1/sync" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sync clients may only read /v1/sync"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// caller is the name in the client certificate, for the log.
func caller(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "unknown"
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// syncClient says whether the call comes from a sync client (the client certificate's
// name is in SyncClients).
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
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
