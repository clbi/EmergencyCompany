package intranet

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/pki"
)

// documentKind is a heading on the page with its documents.
type documentKind struct {
	Title     string
	Documents []export.Document
}

// documentKinds groups the documents, which the store keeps in the order of the kinds.
func documentKinds(docs []export.Document) []documentKind {
	var out []documentKind
	for _, d := range docs {
		title := export.KindOf(d.Kind).Title
		if len(out) == 0 || out[len(out)-1].Title != title {
			out = append(out, documentKind{Title: title})
		}
		k := &out[len(out)-1]
		k.Documents = append(k.Documents, d)
	}
	return out
}

// document sends a document to someone who has signed in.
func (s *server) document(w http.ResponseWriter, r *http.Request) {
	d, err := s.docs.Get(r.PathValue("id"))
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "The document is no longer published.", http.StatusNotFound)
		return
	}
	if err != nil {
		s.log.Error("a document could not be read", "document", r.PathValue("id"), "error", err)
		http.Error(w, "The document cannot be read right now.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", d.ContentType())
	w.Header().Set("Content-Disposition", d.Disposition())
	http.ServeContent(w, r, "", d.Updated, bytes.NewReader(d.Data))
}

// PublishRequest is a document with its content, as the conductor sends it.
type PublishRequest struct {
	Document export.Document `json:"document"`
	Data     []byte          `json:"data"`
}

// documentsAPI is where the conductor publishes documents. The conductor
// decides which ones are here:
//
//	GET    /v1/documents       the published documents
//	PUT    /v1/documents       adds or replaces one
//	DELETE /v1/documents/{id}  takes one away
func documentsAPI(docs *docstore.Store, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, code int, err error) {
		httpjson.Write(w, code, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("GET /v1/documents", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, append([]export.Document{}, docs.List()...))
	})
	mux.HandleFunc("PUT /v1/documents", func(w http.ResponseWriter, r *http.Request) {
		var req PublishRequest
		// The content is a third larger as base64.
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, export.MaxDocument*4/3+1<<20)).Decode(&req); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		req.Document.Data = req.Data
		if err := req.Document.Check(); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		if err := docs.Put(req.Document); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		log.Info("document published", "document", req.Document.ID, "title", req.Document.Title)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /v1/documents/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := docs.Remove(r.PathValue("id")); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		log.Info("document taken away", "document", r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})
	// The conductor's CA also gives certificates to other services, so the name matters.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != pki.ConductorName {
			fail(w, http.StatusForbidden, errors.New("only the conductor may publish documents"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}
