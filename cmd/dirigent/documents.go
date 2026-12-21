package main

// The crisis documents (ADR 0027): collected with ec-export's guide before
// the attack, or added on the Export package page. The conductor keeps all of
// them in the state directory, which is in the backup, and publishes the
// chosen ones on the intranet.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/docstore"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/intranet"
)

// intranetAdminPort is the intranet's API for the conductor.
const intranetAdminPort = "7444"

type documents struct {
	store *docstore.Store
	log   *slog.Logger
	// changed wakes run.
	changed chan struct{}

	mu sync.Mutex
	// published are the checksums on the intranet at the last contact, by ID.
	published map[string]string
	err       error
}

func openDocuments(stateDir string, log *slog.Logger) (*documents, error) {
	st, err := docstore.Open(filepath.Join(stateDir, "documents"))
	if err != nil {
		return nil, err
	}
	return &documents{store: st, log: log, changed: make(chan struct{}, 1), published: map[string]string{}}, nil
}

// list gives the documents without their content. A nil documents is empty.
func (d *documents) list() []export.Document {
	if d == nil {
		return nil
	}
	return d.store.List()
}

// add takes in the documents from a package. The choice to publish made here
// on the conductor goes before the one in the package.
func (d *documents) add(docs []export.Document) error {
	if d == nil || len(docs) == 0 {
		return nil
	}
	have := d.store.List()
	docs = slices.Clone(docs)
	for i := range docs {
		if j := slices.IndexFunc(have, func(o export.Document) bool { return o.ID == docs[i].ID }); j >= 0 {
			docs[i].Publish = have[j].Publish
		}
	}
	defer d.sync()
	return d.store.Put(docs...)
}

// sync brings the intranet up to date soon.
func (d *documents) sync() {
	if d == nil {
		return
	}
	select {
	case d.changed <- struct{}{}:
	default:
	}
}

// run keeps the intranet up to date: at every change, every minute until it
// has succeeded, and otherwise every hour in case the intranet was restored
// from a backup.
func (d *documents) run(ctx context.Context, sync func(context.Context) error) {
	for {
		err := sync(ctx)
		d.mu.Lock()
		if err != nil && d.err == nil {
			d.log.Info("the documents on the intranet are not up to date yet", "error", err)
		}
		d.err = err
		d.mu.Unlock()
		wait := time.Hour
		if err != nil {
			wait = time.Minute
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-d.changed:
			t.Stop()
		case <-t.C:
		}
	}
}

// syncDocuments makes the intranet have the published documents and no others.
func (env *Env) syncDocuments(ctx context.Context) error {
	if !env.stepDone("intranet") {
		if slices.ContainsFunc(env.Documents.list(), func(d export.Document) bool { return d.Publish }) {
			return errors.New("the intranet is not deployed yet")
		}
		return nil
	}
	return env.Documents.syncWith(func(method, path string, in, out any) error {
		return env.adminCall(ctx, method, intranetAdmin, path, in, out)
	})
}

func (d *documents) syncWith(call func(method, path string, in, out any) error) error {
	var there []export.Document
	if err := call(http.MethodGet, "/v1/documents", nil, &there); err != nil {
		return err
	}
	published := map[string]string{}
	for _, t := range there {
		published[t.ID] = t.SHA256
	}
	defer func() {
		d.mu.Lock()
		d.published = published
		d.mu.Unlock()
	}()
	want := map[string]bool{}
	var errs []error
	for _, doc := range d.store.List() {
		if !doc.Publish {
			continue
		}
		want[doc.ID] = true
		if slices.ContainsFunc(there, func(t export.Document) bool {
			return t.ID == doc.ID && t.SHA256 == doc.SHA256 && t.Title == doc.Title && t.Kind == doc.Kind
		}) {
			continue
		}
		full, err := d.store.Get(doc.ID)
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed in the meantime; that change starts a new round
		}
		if err == nil {
			err = call(http.MethodPut, "/v1/documents", intranet.PublishRequest{Document: full, Data: full.Data}, nil)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		published[doc.ID] = doc.SHA256
	}
	for _, t := range there {
		if want[t.ID] {
			continue
		}
		if err := call(http.MethodDelete, "/v1/documents/"+url.PathEscape(t.ID), nil, nil); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(published, t.ID)
	}
	return errors.Join(errs...)
}

// documentItem is a document on the Export package page.
type documentItem struct {
	export.Document
	// Published says that the document is on the intranet now.
	Published bool `json:"published"`
}

type documentsState struct {
	Documents []documentItem        `json:"documents"`
	Kinds     []export.DocumentKind `json:"kinds"`
	// Pending is why the intranet does not match the choices yet.
	Pending string `json:"pending,omitempty"`
}

func (d *documents) state() documentsState {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := documentsState{Documents: []documentItem{}, Kinds: export.DocumentKinds}
	left := len(d.published)
	behind := false
	for _, doc := range d.store.List() {
		sum, there := d.published[doc.ID]
		if there {
			left--
		}
		behind = behind || doc.Publish != there || (there && sum != doc.SHA256)
		s.Documents = append(s.Documents, documentItem{doc, there})
	}
	if behind || left > 0 {
		s.Pending = "The intranet is being updated."
		if d.err != nil {
			s.Pending = "The intranet will be updated when it can be reached: " + d.err.Error()
		}
	}
	return s
}

func (d *documents) api() http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, code int, err error) {
		if errors.Is(err, fs.ErrNotExist) {
			code, err = http.StatusNotFound, errors.New("the document does not exist")
		}
		httpjson.Write(w, code, map[string]string{"error": err.Error()})
	}
	mux.HandleFunc("GET /api/documents", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, d.state())
	})
	mux.HandleFunc("POST /api/documents", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, export.MaxDocument))
		if err != nil {
			fail(w, http.StatusRequestEntityTooLarge, errors.New("the document is too large"))
			return
		}
		q := r.URL.Query()
		doc, err := export.NewDocument(q.Get("kind"), q.Get("title"), q.Get("name"), data)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		if err := d.store.Put(doc); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		httpjson.Write(w, http.StatusOK, d.state())
	})
	mux.HandleFunc("GET /api/documents/{id}", func(w http.ResponseWriter, r *http.Request) {
		doc, err := d.store.Get(r.PathValue("id"))
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", doc.ContentType())
		w.Header().Set("Content-Disposition", doc.Disposition())
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, "", doc.Updated, bytes.NewReader(doc.Data))
	})
	mux.HandleFunc("PUT /api/documents/{id}", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Publish *bool `json:"publish"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || req.Publish == nil {
			fail(w, http.StatusBadRequest, errors.New("publish is missing"))
			return
		}
		if err := d.store.Change(r.PathValue("id"), func(doc *export.Document) { doc.Publish = *req.Publish }); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		d.sync()
		httpjson.Write(w, http.StatusOK, d.state())
	})
	mux.HandleFunc("DELETE /api/documents/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.store.Remove(r.PathValue("id")); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		d.sync()
		httpjson.Write(w, http.StatusOK, d.state())
	})
	return mux
}
