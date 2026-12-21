package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
)

// fakeReview is the git server's API for statuses and comments.
type fakeReview struct {
	mu       sync.Mutex
	statuses map[string]map[string]string
	comments map[int64]string
	next     int64
}

func (f *fakeReview) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/repos/foretaget/miljo")
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/statuses/"):
		f.statuses[strings.TrimPrefix(path, "/statuses/")] = body
	case r.Method == http.MethodGet && path == "/issues/1/comments":
		var out []map[string]any
		for id, c := range f.comments {
			out = append(out, map[string]any{"id": id, "body": c, "user": map[string]string{"login": "dirigenten"}})
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	case r.Method == http.MethodPost && path == "/issues/1/comments":
		f.next++
		f.comments[f.next] = body["body"]
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/issues/comments/"):
		f.comments[1] = body["body"]
	default:
		http.Error(w, "unknown "+r.Method+" "+path, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func prBody(sha string) []byte {
	b, _ := json.Marshal(map[string]any{"action": "synchronized", "number": 1, "pull_request": map[string]any{
		"state": "open", "head": map[string]string{"ref": "andring", "sha": sha}, "base": map[string]string{"ref": "main"}}})
	return b
}

// A pull request that adds a user gets a green status with what
// runs again; one that changes the domain gets red with an explanation.
func TestReviewPR(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	eng, err := plan.New(Steps(env), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ms.eng = eng
	fake := &fakeReview{statuses: map[string]map[string]string{}, comments: map[int64]string{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	ms.apiClient = srv.Client()
	server, _ := miljo.OpenRepo(filepath.Join(t.TempDir(), "server.git"))
	if err := ms.saveFjarr(fjarrFil{URL: server.Dir, API: srv.URL + "/api/v1"}); err != nil {
		t.Fatal(err)
	}
	c1, _ := ms.Sync(ctx, dirigentenForfattare)
	if err := ms.remoteSync(ctx); err != nil {
		t.Fatal(err)
	}
	n := 0
	commitOnBranch := func(b []byte) string {
		n++
		ref := "andring" + string(rune('0'+n))
		if err := server.SetRef(ctx, "refs/heads/"+ref, c1); err != nil {
			t.Fatal(err)
		}
		c, err := server.Commit(ctx, ref, c1, b, miljo.Forfattare{Namn: "eva", Epost: "e@x"}, "change", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	branch := func(change func(*miljo.Foretaget)) string {
		f, _ := server.Load(ctx, c1)
		change(f)
		b, _ := f.Marshal()
		return commitOnBranch(b)
	}

	ok := branch(func(f *miljo.Foretaget) {
		f.Grupper = append(f.Grupper, miljo.Grupp{Namn: "ekonomi"})
		f.Anvandare = append(f.Anvandare, miljo.Anvandare{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg", Grupper: []string{"ekonomi"}})
	})
	if err := ms.reviewPR(ctx, prBody(ok)); err != nil {
		t.Fatal(err)
	}
	st := fake.statuses[ok]
	if st["state"] != "success" || st["context"] != "dirigenten" || st["description"] != "Directory users and groups run again" {
		t.Errorf("status = %v", st)
	}
	if c := fake.comments[1]; !strings.Contains(c, "Add the user bo to ekonomi") || !strings.Contains(c, "- Directory users and groups") {
		t.Errorf("kommentar:\n%s", c)
	}

	bad := branch(func(f *miljo.Foretaget) { f.Foretag.Doman = "fabrikam.se" })
	if err := ms.reviewPR(ctx, prBody(bad)); err != nil {
		t.Fatal(err)
	}
	st = fake.statuses[bad]
	if st["state"] != "failure" || !strings.Contains(st["description"], "foretag.doman cannot be changed without reinstalling") {
		t.Errorf("status = %v", st)
	}
	// The comment is updated instead of a new one being written.
	if len(fake.comments) != 1 || !strings.Contains(fake.comments[1], "Cannot be changed without reinstalling") {
		t.Errorf("kommentarer = %v", fake.comments)
	}

	// An invalid file gets a red status saying where the error is.
	g := ms.granska(ctx, c1, c1)
	if g.State != "success" || g.Description != "Nothing changes in the environment" {
		t.Errorf("unchanged = %+v", g)
	}
	cInvalid := commitOnBranch([]byte("version: 1\nforetag: {}\nskrivare: []\n"))
	if err := ms.reviewPR(ctx, prBody(cInvalid)); err != nil {
		t.Fatal(err)
	}
	if st := fake.statuses[cInvalid]; st["state"] != "failure" || st["description"] != "foretaget.yaml is invalid" {
		t.Errorf("status = %v", st)
	}
	if !strings.Contains(fake.comments[1], "skrivare: unknown field") {
		t.Errorf("kommentar:\n%s", fake.comments[1])
	}
}
