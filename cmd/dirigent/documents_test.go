package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/services/intranet"
)

// fakeIntranet is what syncWith calls.
type fakeIntranet struct {
	docs map[string]export.Document
	puts int
	err  error
}

func (f *fakeIntranet) call(method, path string, in, out any) error {
	if f.err != nil {
		return f.err
	}
	switch method {
	case http.MethodGet:
		list := out.(*[]export.Document)
		for _, d := range f.docs {
			*list = append(*list, d)
		}
	case http.MethodPut:
		req := in.(intranet.PublishRequest)
		f.docs[req.Document.ID] = req.Document
		f.puts++
	case http.MethodDelete:
		delete(f.docs, strings.TrimPrefix(path, "/v1/documents/"))
	}
	return nil
}

func TestDocumentsFromPackageToIntranet(t *testing.T) {
	dir := t.TempDir()
	docs, err := openDocuments(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	st, err := openExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Export: st, Documents: docs}
	do := func(h http.Handler, method, path string, body []byte) documentsState {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(body)))
		if w.Code/100 != 2 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var s documentsState
		_ = json.Unmarshal(w.Body.Bytes(), &s)
		return s
	}
	plan, err := export.NewDocument("crisis-plan", "Plan", "plan.txt", []byte("call Anna"))
	if err != nil {
		t.Fatal(err)
	}
	plan.Publish = true
	policy, err := export.NewDocument("insurance", "Policy", "policy.pdf", []byte("%PDF"))
	if err != nil {
		t.Fatal(err)
	}
	b := testBundle()
	b.Documents = []export.Document{policy, plan}
	var buf bytes.Buffer
	if err := export.Write(&buf, b, ""); err != nil {
		t.Fatal(err)
	}
	load := env.exportAPI(func() string { return "" }, nil)
	do(load, "POST", "/api/export", buf.Bytes())
	if len(st.get().Documents) != 0 || len(env.exportSummary("").Checklist) != 10 {
		t.Fatalf("package: %+v", st.get().Documents)
	}

	api := docs.api()
	s := do(api, "GET", "/api/documents", nil)
	if len(s.Documents) != 2 || s.Documents[0].Title != "Plan" || s.Pending == "" {
		t.Fatalf("%+v", s)
	}
	// Only the chosen one ends up on the intranet, and what is foreign there goes away.
	in := &fakeIntranet{docs: map[string]export.Document{"old": {ID: "old"}}}
	for range 2 {
		if err := docs.syncWith(in.call); err != nil {
			t.Fatal(err)
		}
	}
	if len(in.docs) != 1 || string(in.docs[plan.ID].Data) != "call Anna" || in.puts != 1 {
		t.Fatalf("%+v", in)
	}
	if s = do(api, "GET", "/api/documents", nil); s.Pending != "" || !s.Documents[0].Published || s.Documents[1].Published {
		t.Fatalf("%+v", s)
	}

	// Taken away while the intranet cannot be reached: the page says that it is still there.
	in.err = errors.New("no contact")
	do(api, "PUT", "/api/documents/"+plan.ID, []byte(`{"publish":false}`))
	if err := docs.syncWith(in.call); err == nil {
		t.Fatal("no error")
	}
	if s = do(api, "GET", "/api/documents", nil); s.Pending == "" || !s.Documents[0].Published {
		t.Fatalf("%+v", s)
	}
	in.err = nil
	if err := docs.syncWith(in.call); err != nil || len(in.docs) != 0 {
		t.Fatalf("%v %+v", err, in.docs)
	}

	// The same package again does not undo the choice made here, and removing
	// the package leaves the documents.
	do(load, "POST", "/api/export", buf.Bytes())
	do(load, "DELETE", "/api/export", nil)
	again, err := openDocuments(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l := again.list(); len(l) != 2 || l[0].Publish {
		t.Fatalf("%+v", l)
	}
	if d, err := again.store.Get(policy.ID); err != nil || string(d.Data) != "%PDF" {
		t.Fatalf("%v %+v", err, d)
	}
	if s = do(api, "DELETE", "/api/documents/"+plan.ID, nil); len(s.Documents) != 1 {
		t.Fatalf("%+v", s)
	}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest("GET", "/api/documents/"+plan.ID, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("a removed document: %d", w.Code)
	}
}
