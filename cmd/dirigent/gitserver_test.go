package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/gitserver"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func TestForgejoAvbildenFoljerMed(t *testing.T) {
	b, err := os.ReadFile("../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\n"+gitserver.Image+"\n") {
		t.Fatalf("%s saknas i image/avbilder.txt", gitserver.Image)
	}
}

// fakeForgejoAPI är git-serverns API i minnet.
type fakeForgejoAPI struct {
	mu    sync.Mutex
	calls []string
	have  map[string]bool
	hooks []map[string]any
}

func (f *fakeForgejoAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, _ := r.BasicAuth(); u != "dirigenten" || p != "pw" {
		http.Error(w, "nej", http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	f.calls = append(f.calls, r.Method+" "+path)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == http.MethodGet && path == "/orgs/foretaget/teams":
		var teams []map[string]any
		if f.have["team"] {
			teams = append(teams, map[string]any{"id": 1, "name": "admins"})
		}
		_ = json.NewEncoder(w).Encode(teams)
		return
	case r.Method == http.MethodGet && path == "/repos/foretaget/miljo/hooks":
		_ = json.NewEncoder(w).Encode(f.hooks)
		return
	case r.Method == http.MethodGet:
		if !f.have[path] {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("{}"))
		return
	case r.Method == http.MethodPost && path == "/orgs":
		f.have["/orgs/foretaget"] = true
	case r.Method == http.MethodPost && path == "/orgs/foretaget/teams":
		f.have["team"] = true
	case r.Method == http.MethodPost && path == "/orgs/foretaget/repos":
		f.have["/repos/foretaget/miljo"] = true
	case r.Method == http.MethodPost && path == "/repos/foretaget/miljo/hooks":
		body["id"] = 7
		f.hooks = append(f.hooks, body)
	case r.Method == http.MethodPost && path == "/repos/foretaget/miljo/branch_protections":
		if body["enable_status_check"] != true || body["push_whitelist_usernames"].([]any)[0] != "dirigenten" {
			http.Error(w, "fel skydd", http.StatusBadRequest)
			return
		}
		f.have["/repos/foretaget/miljo/branch_protections/main"] = true
	}
	w.WriteHeader(http.StatusCreated)
}

func TestSetupForgejo(t *testing.T) {
	ctx := context.Background()
	fake := &fakeForgejoAPI{have: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	api := &forgejoAPI{base: srv.URL + "/api/v1", user: "dirigenten", pw: "pw", hc: srv.Client()}
	for range 2 {
		if err := setupForgejo(ctx, api, "Contoso", "admins", "http://10.20.0.2:8080/api/miljo/webhook", "s"); err != nil {
			t.Fatal(err)
		}
		if err := protectMain(ctx, api); err != nil {
			t.Fatal(err)
		}
	}
	all := strings.Join(fake.calls, "\n")
	for _, want := range []string{"POST /orgs", "POST /orgs/foretaget/teams", "POST /orgs/foretaget/repos",
		"POST /repos/foretaget/miljo/hooks", "PATCH /repos/foretaget/miljo/hooks/7",
		"POST /repos/foretaget/miljo/branch_protections", "PATCH /repos/foretaget/miljo/branch_protections/main"} {
		if !strings.Contains(all, want) {
			t.Errorf("saknar %q i\n%s", want, all)
		}
	}
	if strings.Count(all, "POST /orgs\n") != 1 || len(fake.hooks) != 1 {
		t.Errorf("skapade två gånger:\n%s", all)
	}
}

func signed(t *testing.T, h http.Handler, secret, event string, body any) int {
	t.Helper()
	b, _ := json.Marshal(body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(b)
	req := httptest.NewRequest(http.MethodPost, "/api/miljo/webhook", strings.NewReader(string(b)))
	req.Header.Set("X-Forgejo-Event", event)
	req.Header.Set("X-Forgejo-Signature", hex.EncodeToString(mac.Sum(nil)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestWebhook(t *testing.T) {
	env, ms, _, _ := miljoEnv(t)
	sec, err := openSecrets(env.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	env.Secrets = sec
	if _, err := sec.set("git.webhook", "hemligt"); err != nil {
		t.Fatal(err)
	}
	h := ms.webhook()
	push := map[string]any{"ref": "refs/heads/main", "after": "0123456789abcdef", "pusher": map[string]string{"login": "eva"}}
	if code := signed(t, h, "fel", "push", push); code != http.StatusUnauthorized {
		t.Errorf("fel signatur gav %d", code)
	}
	if code := signed(t, h, "hemligt", "push", push); code != http.StatusNoContent {
		t.Errorf("rätt signatur gav %d", code)
	}
	select {
	case <-ms.kickRemote:
	default:
		t.Error("webhooken väckte inte synken mot git-servern")
	}
}

func TestRemoteSync(t *testing.T) {
	ctx := context.Background()
	env, ms, dir, _ := miljoEnv(t)
	server, err := miljo.OpenRepo(filepath.Join(t.TempDir(), "server.git"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ms.saveFjarr(fjarrFil{URL: server.Dir, Web: "https://git.contoso.se"}); err != nil {
		t.Fatal(err)
	}
	c1, _ := ms.Sync(ctx, dirigentenForfattare)
	if err := ms.remoteSync(ctx); err != nil {
		t.Fatal(err)
	}
	if h, _ := server.Head(ctx, miljo.Gren); h != c1 {
		t.Fatal("repot skickades inte till git-servern")
	}

	// En pull request mergas på git-servern.
	f, _ := server.Load(ctx, c1)
	f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, _ := server.Commit(ctx, miljo.Gren, c1, b, miljo.Forfattare{Namn: "eva", Epost: "e@x"}, "intranät", time.Time{})
	// Samtidigt läggs en användare till i GUI:t.
	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg"})
	c3, err := ms.Sync(ctx, ms.author("anna@contoso.se"))
	if err != nil {
		t.Fatal(err)
	}
	<-ms.kickRemote
	if err := ms.remoteSync(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := server.Load(ctx, miljo.Gren)
	if err != nil || len(got.DNS.Poster) != 1 || len(got.Anvandare) != 1 {
		t.Fatalf("git-servern har %v %+v", err, got)
	}
	head, _ := ms.repo.Head(ctx, miljo.Gren)
	if sh, _ := server.Head(ctx, miljo.Gren); sh != head || head == c3 || !ms.repo.IsAncestor(ctx, c2, head) {
		t.Fatal("main är inte i takt med git-servern")
	}
	select {
	case <-ms.kick:
	default:
		t.Error("avstämningen väcktes inte")
	}
	if st := ms.remote.snapshot(); st["fel"] != "" || st["fore"] != false || len(st["krockar"].([]string)) != 0 {
		t.Errorf("läge = %v", st)
	}
	_ = env
}
