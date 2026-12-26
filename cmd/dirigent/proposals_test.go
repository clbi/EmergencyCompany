package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/githttp"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// proposalFixture is a conductor with an environment repo, where eva is an
// administrator and bo is not.
type proposalFixture struct {
	t    *testing.T
	env  *Env
	ms   *envStore
	dir  *fakeDirectory
	main string
	log  *bytes.Buffer
	user string
}

func newProposalFixture(t *testing.T) *proposalFixture {
	t.Helper()
	ctx := t.Context()
	env, ms, dir, _ := miljoEnv(t)
	eng, err := plan.New(Steps(env), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ms.eng = eng
	f := &proposalFixture{t: t, env: env, ms: ms, dir: dir, log: &bytes.Buffer{}, user: "eva"}
	ms.log = slog.New(slog.NewTextHandler(f.log, nil))
	_, _ = dir.PutUser(ctx, ldap.User{UID: "eva", GivenName: "Eva", Surname: "Ek", UIDNumber: 10001})
	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg", UIDNumber: 10002})
	_, _ = dir.PutGroup(ctx, ldap.Group{CN: "admins", Members: []string{"eva"}})
	if f.main, err = ms.Sync(ctx, conductorAuthor); err != nil {
		t.Fatal(err)
	}
	return f
}

// file is company.yaml on main with a change.
func (f *proposalFixture) file(change func(*company.Description)) string {
	f.t.Helper()
	d, _, err := f.ms.current(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	change(d)
	b, err := d.Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func addRecord(name, ip string) func(*company.Description) {
	return func(d *company.Description) {
		d.DNS.Records = append(d.DNS.Records, company.DNSPost{Name: name, Type: "A", Value: ip})
	}
}

// call calls the Environment page's API as f.user.
func (f *proposalFixture) call(method, path string, in any, out any) int {
	f.t.Helper()
	b, _ := json.Marshal(in)
	rec := httptest.NewRecorder()
	f.ms.api(func(*http.Request) string { return f.user }).ServeHTTP(rec, httptest.NewRequest(method, "/api/miljo"+path, bytes.NewReader(b)))
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			f.t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
	}
	return rec.Code
}

func (f *proposalFixture) propose(title string, change func(*company.Description)) proposalView {
	f.t.Helper()
	var v proposalView
	if code := f.call("POST", "/proposals", proposalRequest{Title: title, File: f.file(change), Base: f.main}, &v); code != 200 {
		f.t.Fatalf("propose: %d", code)
	}
	return v
}

func TestProposalFromTheGUI(t *testing.T) {
	f := newProposalFixture(t)
	ctx := t.Context()
	v := f.propose("Add the wiki", addRecord("wiki", "10.20.0.51"))
	if v.Number != 1 || v.State != "open" || v.Author != "eva" || v.Review == nil || !v.Review.OK || len(v.Review.Changes) != 1 ||
		v.Review.Description != "DNS run again" && !strings.HasSuffix(v.Review.Description, " run again") || !strings.Contains(v.Diff, "+") {
		t.Fatalf("%+v %+v", v, v.Review)
	}
	if h, _ := f.ms.repo.Head(ctx, company.Branch); h != f.main {
		t.Fatal("main was changed by the proposal")
	}
	f.user = "anna"
	if code := f.call("POST", "/proposals/1/comments", map[string]string{"text": "Looks good\u202e"}, &v); code != 200 || len(v.Comments) != 1 || v.Comments[0].Text != "Looks good" || v.Comments[0].By != "anna" {
		t.Fatalf("%d %+v", code, v.Comments)
	}
	// It is changed after anna opened it: what is merged is what was seen.
	seen := v.Head
	if code := f.call("PUT", "/proposals/1", proposalRequest{File: f.file(addRecord("wiki", "10.20.0.52")), Base: seen}, &v); code != 200 || v.Head == seen {
		t.Fatalf("edit: %d", code)
	}
	if code := f.call("POST", "/proposals/1/merge", map[string]string{"head": seen}, nil); code != http.StatusConflict {
		t.Fatalf("an old version was merged: %d", code)
	}
	if code := f.call("POST", "/proposals/1/merge", map[string]string{"head": v.Head}, &v); code != 200 || v.State != "merged" || v.ClosedBy != "anna" || !strings.Contains(v.Diff, "10.20.0.52") {
		t.Fatalf("merge: %d %+v", code, v)
	}
	got, head, _ := f.ms.current(ctx)
	if len(got.DNS.Records) != 1 || got.DNS.Records[0].Value != "10.20.0.52" || head != v.Commit {
		t.Fatalf("main: %+v", got.DNS)
	}
	c, _ := f.ms.repo.Log(ctx, head, 1)
	if c[0].Author != "eva" || c[0].Subject != "Add the wiki" || !strings.Contains(c[0].Message, "Change proposal #1, merged by anna.") || c[0].Parents[0] != f.main {
		t.Errorf("commit: %+v", c[0])
	}
	if !strings.Contains(f.log.String(), `msg="environment changed by a proposal" by=anna commit=`+head[:12]) {
		t.Errorf("log:\n%s", f.log)
	}
	select {
	case <-f.ms.kick:
	default:
		t.Error("the reconciliation was not woken")
	}
	if _, err := f.ms.repo.Head(ctx, "refs/heads/proposal-1"); err == nil {
		t.Error("the merged branch is left")
	}
	if code := f.call("POST", "/proposals/1/merge", map[string]string{"head": v.Head}, nil); code != http.StatusConflict {
		t.Errorf("merged twice: %d", code)
	}
	// Everything is still there after a restart.
	ps, err := openProposals(f.env.StateDir)
	if p, ok := ps.get(1); err != nil || !ok || p.State != "merged" || len(p.Comments) != 1 {
		t.Errorf("%v %+v", err, p)
	}
}

// Two proposals from the same main: the second is brought up to date by the
// merge, unless they change the same thing.
func TestProposalsMadeAtTheSameTime(t *testing.T) {
	f := newProposalFixture(t)
	a := f.propose("The wiki", addRecord("wiki", "10.20.0.51"))
	b := f.propose("Another name", func(d *company.Description) { d.Company.Name = "Contoso Sverige AB" })
	c := f.propose("A third name", func(d *company.Description) { d.Company.Name = "Fabrikam AB" })
	for _, v := range []proposalView{a, b} {
		if code := f.call("POST", "/proposals/"+string(rune('0'+v.Number))+"/merge", map[string]string{"head": v.Head}, nil); code != 200 {
			t.Fatalf("%s: %d", v.Title, code)
		}
	}
	got, _, _ := f.ms.current(t.Context())
	if got.Company.Name != "Contoso Sverige AB" || len(got.DNS.Records) != 1 {
		t.Fatalf("%+v", got)
	}
	var v proposalView
	f.call("GET", "/proposals/3", nil, &v)
	if v.Review.OK || strings.Join(v.Review.Problems, "") != "company.name has been changed on main too" {
		t.Errorf("%+v", v.Review)
	}
	if code := f.call("POST", "/proposals/3/merge", map[string]string{"head": c.Head}, nil); code != http.StatusConflict {
		t.Errorf("a clash was merged: %d", code)
	}
	if code := f.call("POST", "/proposals/3/close", nil, &v); code != 200 || v.State != "closed" || !strings.Contains(v.Diff, "Fabrikam") {
		t.Errorf("close: %d %+v", code, v)
	}
}

func TestProposalsThatCannotBeMerged(t *testing.T) {
	f := newProposalFixture(t)
	v := f.propose("Another domain", func(d *company.Description) { d.Company.Domain = "fabrikam.se" })
	if v.Review.OK || v.Review.Description != "company.domain cannot be changed without reinstalling" || len(v.Review.Problems) != 1 {
		t.Errorf("%+v", v.Review)
	}
	if code := f.call("POST", "/proposals", proposalRequest{Title: "Broken", File: "version: 2\nprinters: []\n", Base: f.main}, &v); code != 200 || v.Review.OK || !strings.Contains(strings.Join(v.Review.Problems, "\n"), "printers: unknown field") {
		t.Errorf("%d %+v", code, v.Review)
	}
	for _, n := range []string{"1", "2"} {
		var p proposalView
		f.call("GET", "/proposals/"+n, nil, &p)
		if code := f.call("POST", "/proposals/"+n+"/merge", map[string]string{"head": p.Head}, nil); code != http.StatusConflict {
			t.Errorf("%s was merged: %d", n, code)
		}
	}
	for what, req := range map[string]proposalRequest{
		"nothing":  {Title: "Nothing", File: f.file(func(*company.Description) {}), Base: f.main},
		"no title": {Title: " \n", File: f.file(addRecord("a", "10.0.0.1")), Base: f.main},
	} {
		if code := f.call("POST", "/proposals", req, nil); code != http.StatusConflict {
			t.Errorf("%s: %d", what, code)
		}
	}
	if code := f.call("POST", "/proposals", proposalRequest{Title: "x", File: "", Base: "--help"}, nil); code != http.StatusBadRequest {
		t.Errorf("an invalid base: %d", code)
	}
	var g review
	if code := f.call("POST", "/proposals/check", proposalRequest{File: f.file(addRecord("wiki", "10.20.0.51")), Base: f.main}, &g); code != 200 || !g.OK || len(g.Changes) != 1 {
		t.Errorf("check: %d %+v", code, g)
	}
	if h, _ := f.ms.repo.Head(t.Context(), company.Branch); h != f.main {
		t.Error("main has changed")
	}
}

func TestGitKeys(t *testing.T) {
	f := newProposalFixture(t)
	ctx := t.Context()
	now := time.Now()
	f.ms.keys.now = func() time.Time { return now }
	// The code on the conductor's screen and ordinary accounts get no key.
	for _, u := range []string{"technician at the conductor", "bo", ""} {
		f.user = u
		if code := f.call("POST", "/keys", map[string]string{"name": "x"}, nil); code != http.StatusForbidden {
			t.Errorf("%q: %d", u, code)
		}
	}
	f.user = "eva"
	var made struct {
		Key   string `json:"key"`
		Entry gitKey `json:"entry"`
	}
	if code := f.call("POST", "/keys", map[string]string{"name": "laptop"}, &made); code != 200 || !strings.HasPrefix(made.Key, "ecgit_") {
		t.Fatalf("%d %+v", code, made)
	}
	b, _ := os.ReadFile(filepath.Join(f.env.StateDir, gitKeysFile))
	if fi, err := os.Stat(filepath.Join(f.env.StateDir, gitKeysFile)); err != nil || fi.Mode().Perm() != 0o600 || strings.Contains(string(b), made.Key) {
		t.Errorf("the file: %v %s", err, b)
	}
	try := func(what, key, want string, wantErr error) {
		t.Helper()
		if u, err := f.ms.authorizeGit(ctx, key); u != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: %q %v", what, u, err)
		}
	}
	eva := ldap.User{UID: "eva", GivenName: "Eva", Surname: "Ek", UIDNumber: 10001}
	try("the key", made.Key, "eva", nil)
	try("another key", made.Key+"x", "", githttp.ErrDenied)
	try("nothing", "", "", githttp.ErrDenied)
	disabled := eva
	disabled.Disabled = true
	_, _ = f.dir.PutUser(ctx, disabled)
	try("a disabled account", made.Key, "", githttp.ErrDenied)
	again := eva
	again.UIDNumber = 10009
	_, _ = f.dir.PutUser(ctx, again)
	try("a new person with the same username", made.Key, "", githttp.ErrDenied)
	_, _ = f.dir.PutUser(ctx, eva)
	_, _ = f.dir.PutGroup(ctx, ldap.Group{CN: "admins"})
	try("no longer an administrator", made.Key, "", githttp.ErrDenied)
	_, _ = f.dir.PutGroup(ctx, ldap.Group{CN: "admins", Members: []string{"eva"}})
	try("an administrator again", made.Key, "eva", nil)
	var list struct {
		Keys []map[string]any `json:"keys"`
	}
	if f.call("GET", "/keys", nil, &list); len(list.Keys) != 1 || list.Keys[0]["hash"] != nil || list.Keys[0]["used"] == nil {
		t.Errorf("%+v", list)
	}
	now = now.AddDate(0, 0, gitKeyDays+1)
	try("an expired key", made.Key, "", githttp.ErrDenied)
	now = now.AddDate(0, 0, -2)
	if code := f.call("DELETE", "/keys/"+made.Entry.ID, nil, nil); code != http.StatusNoContent {
		t.Errorf("remove: %d", code)
	}
	try("a removed key", made.Key, "", githttp.ErrDenied)
}

// The whole way with the git program: clone, push a branch, merge, and push again.
func TestPushedBranchBecomesAProposal(t *testing.T) {
	f := newProposalFixture(t)
	srv := httptest.NewServer(f.ms.gitHandler())
	defer srv.Close()
	u, err := f.env.administrator(t.Context(), "eva")
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := f.ms.keys.create(u, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(t.TempDir(), "work")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		if _, err := os.Stat(work); err == nil {
			cmd.Dir = work
		}
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
			"GIT_AUTHOR_NAME=someone", "GIT_AUTHOR_EMAIL=x@x", "GIT_COMMITTER_NAME=someone", "GIT_COMMITTER_EMAIL=x@x")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("clone", "-q", strings.Replace(srv.URL, "://", "://eva:"+key+"@", 1)+"/company.git", work)
	git("switch", "-q", "-c", "wiki")
	if out := git("push", "origin", "wiki"); !strings.Contains(out, "nothing that is not on main") || len(f.ms.proposals.all()) != 0 {
		t.Errorf("an empty branch:\n%s", out)
	}
	write("company.yaml", f.file(addRecord("wiki", "10.20.0.51")))
	write("notes.txt", "hello")
	git("add", ".")
	git("commit", "-q", "-m", "Add the wiki", "-m", "It moves on Friday.")
	if out := git("push", "origin", "wiki"); !strings.Contains(out, "remote: Change proposal #1 is created: ") || !strings.Contains(out, "run again") {
		t.Errorf("push:\n%s", out)
	}
	var v proposalView
	f.call("GET", "/proposals/1", nil, &v)
	// The author is whoever the key belongs to, whatever the commit says.
	if v.Title != "Add the wiki" || v.Description != "It moves on Friday." || v.Author != "eva" || v.Branch != "wiki" ||
		len(v.Review.Notes) != 1 || !strings.Contains(v.Review.Notes[0], "notes.txt") {
		t.Fatalf("%+v %+v", v, v.Review)
	}
	write("company.yaml", "version: 2\nprinters: []\n")
	git("commit", "-q", "-am", "oops")
	if out := git("push", "origin", "wiki"); !strings.Contains(out, "#1 is updated: company.yaml is invalid") || !strings.Contains(out, "printers: unknown field") {
		t.Errorf("push:\n%s", out)
	}
	write("company.yaml", f.file(addRecord("wiki", "10.20.0.52")))
	git("commit", "-q", "-am", "fixed")
	git("push", "-q", "origin", "wiki")
	f.call("GET", "/proposals/1", nil, &v)
	if code := f.call("POST", "/proposals/1/merge", map[string]string{"head": v.Head}, nil); code != 200 {
		t.Fatalf("merge: %d", code)
	}
	git("switch", "-q", "main")
	git("pull", "-q", "--ff-only")
	if b, _ := os.ReadFile(filepath.Join(work, "company.yaml")); !strings.Contains(string(b), "10.20.0.52") {
		t.Errorf("main after the merge:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(work, "notes.txt")); err == nil {
		t.Error("another file came along to main")
	}
	// A removed branch closes its proposal.
	git("switch", "-q", "-c", "name")
	write("company.yaml", f.file(func(d *company.Description) { d.Company.Name = "Fabrikam AB" }))
	git("commit", "-q", "-am", "Another name")
	git("push", "-q", "origin", "name")
	if out := git("push", "origin", ":name"); !strings.Contains(out, "Change proposal #2 is closed.") {
		t.Errorf("remove:\n%s", out)
	}
	// A branch that does not start from main can be read but not merged.
	git("switch", "-q", "--orphan", "other")
	write("company.yaml", "version: 2\n")
	git("add", ".")
	git("commit", "-q", "-m", "Something else")
	if out := git("push", "origin", "other"); !strings.Contains(out, "does not start from main") {
		t.Errorf("orphan:\n%s", out)
	}
	if f.call("GET", "/proposals", nil, nil) != 200 || f.call("GET", "/proposals/3", nil, nil) != 200 {
		t.Error("the orphan branch cannot be shown")
	}
}
