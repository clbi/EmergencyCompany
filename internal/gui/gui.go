// Package gui is the conductor's web interface: it shows the plan's steps and
// progress live and lets the technician answer questions and rerun steps.
package gui

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/plan"
)

//go:embed static
var static embed.FS

// Engine is what the GUI needs from the plan engine.
type Engine interface {
	Snapshot() []plan.Status
	Subscribe() (<-chan plan.Event, func())
	Answer(questionID, value string) error
	Retry(stepID string) error
	AnsweredQuestions() []plan.Answered
	ChangeAnswer(questionID string) error
}

// Handler returns the GUI's HTTP handler. directory, if not nil,
// handles the user administration API under /api/katalog/.
func Handler(e Engine, directory http.Handler) http.Handler {
	mux := http.NewServeMux()
	if directory != nil {
		for _, m := range []string{"GET", "PUT", "POST", "DELETE"} {
			mux.Handle(m+" /api/katalog/", directory)
		}
	}
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET /", http.FileServerFS(sub))
	mux.HandleFunc("GET /api/steps", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.Snapshot())
	})
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events(w, r, e)
	})
	mux.HandleFunc("POST /api/answers", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			QuestionID string `json:"questionId"`
			Value      string `json:"value"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request")
			return
		}
		if err := e.Answer(body.QuestionID, body.Value); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/answers", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.AnsweredQuestions())
	})
	mux.HandleFunc("POST /api/answers/{id}/change", func(w http.ResponseWriter, r *http.Request) {
		if err := e.ChangeAnswer(r.PathValue("id")); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/steps/{id}/retry", func(w http.ResponseWriter, r *http.Request) {
		if err := e.Retry(r.PathValue("id")); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return securityHeaders(mux)
}

func events(w http.ResponseWriter, r *http.Request, e Engine) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming is not supported")
		return
	}
	ch, unsub := e.Subscribe()
	defer unsub()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	// Start with a full snapshot so that the client never misses anything.
	send := func(name string, v any) bool {
		b, _ := json.Marshal(v)
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send("snapshot", e.Snapshot()) {
		return
	}
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok || !send("step", ev.Step) {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
