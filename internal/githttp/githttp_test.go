package githttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fixture struct {
	t     *testing.T
	repo  string
	url   string
	mu    sync.Mutex
	pushs []string
}

// git runs git as a person would, in dir.
func (f *fixture) git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"GIT_AUTHOR_NAME=eva", "GIT_AUTHOR_EMAIL=eva@x", "GIT_COMMITTER_NAME=eva", "GIT_COMMITTER_EMAIL=eva@x")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f *fixture) must(dir string, args ...string) string {
	f.t.Helper()
	out, err := f.git(dir, args...)
	if err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(out)
}

func (f *fixture) commit(dir, file, content string) string {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.must(dir, "add", ".")
	f.must(dir, "commit", "-q", "-m", "change "+file)
	return f.must(dir, "rev-parse", "HEAD")
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, repo: filepath.Join(t.TempDir(), "repo.git")}
	f.must(".", "init", "-q", "--bare", "--initial-branch=main", f.repo)
	seed := filepath.Join(t.TempDir(), "seed")
	f.must(".", "init", "-q", "--initial-branch=main", seed)
	c := f.commit(seed, "company.yaml", "version: 2\n")
	f.must(seed, "push", "-q", f.repo, "main", "main:refs/ec/secret", "main:refs/remotes/origin/main")
	_ = c
	s := &Server{Dir: f.repo, Name: "company.git", Main: "main", Hidden: []string{"refs/ec", "refs/remotes"}, Realm: "test",
		MainRefused: "main is changed with a proposal", Log: slog.New(slog.DiscardHandler),
		Authorize: func(_ context.Context, pw string) (string, error) {
			switch pw {
			case "right":
				return "eva", nil
			case "down":
				return "", errors.New("the directory does not answer")
			}
			return "", ErrDenied
		},
		Pushed: func(_ context.Context, user string, us []Update) []string {
			f.mu.Lock()
			defer f.mu.Unlock()
			var lines []string
			for _, u := range us {
				f.pushs = append(f.pushs, fmt.Sprintf("%s %s %t %t", user, u.Branch, u.Old != "", u.New != ""))
				lines = append(lines, "Proposal for "+u.Branch)
			}
			return lines
		}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fixture) address(pw string) string {
	return strings.Replace(f.url, "http://", "http://eva:"+pw+"@", 1) + "/company.git"
}

func TestCloneAndPushABranch(t *testing.T) {
	for _, protocol := range []string{"0", "2"} {
		t.Run("protocol "+protocol, func(t *testing.T) {
			f := newFixture(t)
			w := filepath.Join(t.TempDir(), "work")
			f.must(".", "-c", "protocol.version="+protocol, "clone", "-q", f.address("right"), w)
			if refs := f.must(w, "-c", "protocol.version="+protocol, "ls-remote", "origin"); strings.Contains(refs, "refs/ec") ||
				strings.Contains(refs, "refs/remotes") || !strings.Contains(refs, "refs/heads/main") {
				t.Fatalf("the server shows:\n%s", refs)
			}
			f.must(w, "switch", "-q", "-c", "printers")
			c := f.commit(w, "company.yaml", "version: 2\n# printers\n")
			if out := f.must(w, "push", "origin", "printers"); !strings.Contains(out, "remote: Proposal for printers") {
				t.Errorf("the message is not shown:\n%s", out)
			}
			if got := f.must(f.repo, "rev-parse", "refs/heads/printers"); got != c {
				t.Fatalf("the branch is at %s, not %s", got, c)
			}
			// Other people see the branch, and it can be replaced and removed.
			f.must(w, "commit", "-q", "--amend", "-m", "better")
			f.must(w, "push", "-q", "--force", "origin", "printers")
			f.must(w, "fetch", "-q", "origin")
			f.must(w, "push", "-q", "origin", ":printers")
			want := "eva printers false true|eva printers true true|eva printers true false"
			if got := strings.Join(f.pushs, "|"); got != want {
				t.Errorf("pushes = %s", got)
			}
		})
	}
}

func TestMainAndHiddenRefsCannotBePushed(t *testing.T) {
	f := newFixture(t)
	w := filepath.Join(t.TempDir(), "work")
	f.must(".", "clone", "-q", f.address("right"), w)
	before := f.must(f.repo, "for-each-ref")
	f.commit(w, "company.yaml", "version: 2\n# mine\n")
	for ref, why := range map[string]string{"main": "main is changed with a proposal", "refs/ec/secret": "only branches can be pushed",
		"refs/tags/v1": "only branches can be pushed", "refs/remotes/origin/main": "only branches can be pushed"} {
		out, err := f.git(w, "push", "--force", "origin", "HEAD:"+ref)
		if err == nil || !strings.Contains(out, why) {
			t.Errorf("%s: %v\n%s", ref, err, out)
		}
	}
	// One forbidden branch stops the whole push.
	if out, err := f.git(w, "push", "origin", "HEAD:refs/heads/ok", "HEAD:main"); err == nil {
		t.Errorf("accepted:\n%s", out)
	}
	if _, err := f.git(w, "push", "origin", ":main"); err == nil {
		t.Error("main could be removed")
	}
	if after := f.must(f.repo, "for-each-ref"); after != before || len(f.pushs) != 0 {
		t.Errorf("changed: %v\n%s\n%s", f.pushs, before, after)
	}
	// Even if the list of branches were misread, git itself refuses main.
	s := &Server{Dir: f.repo, Main: "main"}
	args := strings.Join(s.command(t.Context(), httptest.NewRequest("POST", "/", nil), "git-receive-pack").Args, " ")
	if !strings.Contains(args, "receive.hideRefs=refs/heads/main") {
		t.Error(args)
	}
}

func TestStrangers(t *testing.T) {
	f := newFixture(t)
	for _, pw := range []string{"wrong", "down"} {
		if out, err := f.git(".", "clone", "-q", f.address(pw), filepath.Join(t.TempDir(), "w")); err == nil {
			t.Errorf("%s: %s", pw, out)
		}
	}
	for _, c := range []struct {
		method, path, pw string
		want             int
	}{
		{"GET", "/company.git/info/refs?service=git-upload-pack", "", http.StatusUnauthorized},
		{"POST", "/company.git/git-receive-pack", "wrong", http.StatusUnauthorized},
		{"GET", "/company.git/info/refs?service=git-upload-pack", "down", http.StatusServiceUnavailable},
		{"GET", "/company.git/info/refs?service=git-upload-archive", "right", http.StatusNotFound},
		{"GET", "/company.git/info/refs", "right", http.StatusNotFound},
		{"GET", "/company.git/HEAD", "right", http.StatusNotFound},
		{"GET", "/company.git/../../etc/passwd", "right", http.StatusNotFound},
		{"GET", "/", "", http.StatusNotFound},
		{"POST", "/company.git/git-receive-pack", "right", http.StatusBadRequest},
	} {
		req, _ := http.NewRequest(c.method, f.url+c.path, strings.NewReader("zzzz"))
		req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		if c.pw != "" {
			req.SetBasicAuth("eva", c.pw)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s (%s): %d, want %d", c.method, c.path, c.pw, resp.StatusCode, c.want)
		}
	}
}

func TestTooLargePushIsRefused(t *testing.T) {
	f := newFixture(t)
	w := filepath.Join(t.TempDir(), "work")
	f.must(".", "clone", "-q", f.address("right"), w)
	big := make([]byte, maxUpload+1<<20)
	rnd, err := os.Open("/dev/urandom")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = rnd.Close() }()
	if _, err := io.ReadFull(rnd, big); err != nil {
		t.Fatal(err)
	}
	f.commit(w, "big", string(big))
	if out, err := f.git(w, "push", "origin", "HEAD:refs/heads/big"); err == nil {
		t.Errorf("accepted:\n%s", out)
	}
	if _, err := f.git(f.repo, "rev-parse", "--verify", "refs/heads/big"); err == nil {
		t.Error("the branch exists")
	}
}

func FuzzReadCommands(f *testing.F) {
	f.Add([]byte("0000"))
	f.Add([]byte(pkt(zeroID+" "+zeroID+" refs/heads/x\x00report-status side-band-64k") + "0000PACK"))
	f.Fuzz(func(t *testing.T, b []byte) {
		raw, _, _, err := readCommands(strings.NewReader(string(b)))
		if err == nil && !strings.HasPrefix(string(b), string(raw)) {
			t.Fatal("git is given something else than what was read")
		}
	})
}
