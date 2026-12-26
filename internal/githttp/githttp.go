// Package githttp serves one bare repo to ordinary git clients over HTTPS
// (git's "smart" protocol), with the git program doing the work. People clone
// and fetch everything, but can only push to branches of their own: the main
// branch is changed by whoever owns the server (ADR 0045).
package githttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxUpload is the largest request body. The repo holds one text file.
	maxUpload = 8 << 20
	// maxCommands is how much of a push may be the list of branches.
	maxCommands = 64 << 10
	// maxAnswer is how much of git's answer to a push is kept.
	maxAnswer = 1 << 20
	// maxAtOnce is how many git processes may run at the same time.
	maxAtOnce = 8
	// timeout is how long one request may take.
	timeout = 2 * time.Minute
	zeroID  = "0000000000000000000000000000000000000000"
)

// ErrDenied from Authorize means that the username and password are not
// accepted. Any other error means that it could not be checked right now.
var ErrDenied = errors.New("access denied")

// Update is a branch that a push has changed.
type Update struct {
	Branch string
	// Old and New are commits. Old is empty for a new branch and New for a
	// removed one.
	Old, New string
}

// Server serves a repo. It is an http.Handler.
type Server struct {
	// Dir is the bare repo.
	Dir string
	// Name is the repo's path in the address, for example "company.git".
	Name string
	// Main is the branch that cannot be pushed to.
	Main string
	// Hidden are prefixes of references that clients never see.
	Hidden []string
	// Realm is shown by git clients that ask for a password.
	Realm string
	// MainRefused is what someone who pushes to Main is told.
	MainRefused string
	// Authorize checks the password and gives the user it belongs to.
	Authorize func(ctx context.Context, password string) (user string, err error)
	// Pushed is called when user has changed branches. What it returns is
	// shown to the user, one line each. May be nil.
	Pushed func(ctx context.Context, user string, updates []Update) []string
	Log    *slog.Logger

	once  sync.Once
	slots chan struct{}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.once.Do(func() { s.slots = make(chan struct{}, maxAtOnce) })
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path, ok := strings.CutPrefix(r.URL.Path, "/"+s.Name+"/")
	service := ""
	switch {
	case !ok:
	case r.Method == http.MethodGet && path == "info/refs":
		service = r.URL.Query().Get("service")
	case r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/x-"+path+"-request":
		service = path
	}
	if service != "git-upload-pack" && service != "git-receive-pack" {
		http.NotFound(w, r)
		return
	}
	// Nothing of the body is read before the password is checked.
	_, pw, _ := r.BasicAuth()
	user, err := "", ErrDenied
	if pw != "" {
		user, err = s.Authorize(r.Context(), pw)
	}
	switch {
	case errors.Is(err, ErrDenied):
		if pw != "" {
			s.Log.Warn("denied sign-in to the git server", "from", r.RemoteAddr)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="`+s.Realm+`", charset="UTF-8"`)
		http.Error(w, "Sign in with an access key as the password.", http.StatusUnauthorized)
		return
	case err != nil:
		s.Log.Warn("the git server could not check an access key", "error", err)
		http.Error(w, "The access key could not be checked right now. Try again in a while.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return
	}
	switch {
	case r.Method == http.MethodGet:
		s.advertise(ctx, w, r, service)
	case service == "git-upload-pack":
		s.fetch(ctx, w, r)
	default:
		s.push(ctx, w, r, user)
	}
}

// command prepares git for service, with settings that do not depend on the
// machine or on the repo's own hooks.
func (s *Server) command(ctx context.Context, r *http.Request, service string, args ...string) *exec.Cmd {
	conf := []string{"core.hooksPath=/dev/null", "receive.fsckObjects=true", "receive.autogc=false",
		"receive.maxInputSize=" + strconv.Itoa(maxUpload), "receive.hideRefs=refs/heads/" + s.Main}
	for _, h := range s.Hidden {
		conf = append(conf, "transfer.hideRefs="+h)
	}
	var all []string
	for _, c := range conf {
		all = append(all, "-c", c)
	}
	all = append(all, strings.TrimPrefix(service, "git-"), "--stateless-rpc")
	cmd := exec.CommandContext(ctx, "git", append(append(all, args...), s.Dir)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C")
	if r.Header.Get("Git-Protocol") == "version=2" {
		cmd.Env = append(cmd.Env, "GIT_PROTOCOL=version=2")
	}
	cmd.WaitDelay = time.Second
	return cmd
}

func (s *Server) run(cmd *exec.Cmd) error {
	var errb bytes.Buffer
	cmd.Stderr = &limited{w: &errb, left: 4 << 10}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return nil
}

func (s *Server) advertise(ctx context.Context, w http.ResponseWriter, r *http.Request, service string) {
	var out bytes.Buffer
	cmd := s.command(ctx, r, service, "--advertise-refs")
	cmd.Stdout = &out
	if err := s.run(cmd); err != nil {
		s.Log.Error("git could not list the branches", "error", err)
		http.Error(w, "The repo cannot be read right now.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
	_, _ = io.WriteString(w, pkt("# service="+service+"\n")+"0000")
	_, _ = w.Write(out.Bytes())
}

// body is the request's body, unpacked and limited.
func body(w http.ResponseWriter, r *http.Request) (io.Reader, error) {
	b := http.MaxBytesReader(w, r.Body, maxUpload)
	if r.Header.Get("Content-Encoding") != "gzip" {
		return b, nil
	}
	z, err := gzip.NewReader(b)
	if err != nil {
		return nil, err
	}
	return http.MaxBytesReader(w, z, maxUpload), nil
}

func (s *Server) fetch(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	in, err := body(w, r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	cmd := s.command(ctx, r, "git-upload-pack")
	cmd.Stdin, cmd.Stdout = in, w
	if err := s.run(cmd); err != nil && ctx.Err() == nil {
		s.Log.Warn("a fetch from the git server failed", "error", err)
	}
}

func (s *Server) push(ctx context.Context, w http.ResponseWriter, r *http.Request, user string) {
	in, err := body(w, r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	raw, cmds, sideband, err := readCommands(in)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	if reason := s.refuse(cmds); reason != "" {
		// The client sends everything before it reads the answer.
		_, _ = io.Copy(io.Discard, in)
		_, _ = io.WriteString(w, refusal(cmds, reason, sideband))
		return
	}
	var out bytes.Buffer
	cmd := s.command(ctx, r, "git-receive-pack")
	cmd.Stdin, cmd.Stdout = io.MultiReader(bytes.NewReader(raw), in), &limited{w: &out, left: maxAnswer}
	if err := s.run(cmd); err != nil {
		// The answer to the client says what was wrong with the push.
		s.Log.Warn("a push to the git server failed", "by", user, "error", err)
	}
	answer := out.Bytes()
	var done []Update
	for _, c := range cmds {
		if s.at(ctx, c.ref) == commit(c.new) && c.old != c.new {
			done = append(done, Update{Branch: strings.TrimPrefix(c.ref, "refs/heads/"), Old: commit(c.old), New: commit(c.new)})
		}
	}
	if len(done) > 0 && s.Pushed != nil {
		// Even if the client has gone, what it changed has to be noticed.
		lines := s.Pushed(context.WithoutCancel(ctx), user, done)
		if rest, ok := bytes.CutSuffix(answer, []byte("0000")); ok && sideband && len(lines) > 0 {
			_, _ = w.Write(rest)
			for _, l := range lines {
				_, _ = io.WriteString(w, pkt("\x02"+l+"\n"))
			}
			answer = []byte("0000")
		}
	}
	_, _ = w.Write(answer)
}

// refuse says why the push is not allowed, or "".
func (s *Server) refuse(cmds []command) string {
	for _, c := range cmds {
		switch {
		case c.ref == "refs/heads/"+s.Main:
			return s.MainRefused
		case !strings.HasPrefix(c.ref, "refs/heads/") || len(c.ref) > 200:
			return "only branches can be pushed"
		}
	}
	return ""
}

// at is the commit ref points to, or "".
func (s *Server) at(ctx context.Context, ref string) string {
	cmd := exec.CommandContext(context.WithoutCancel(ctx), "git", "--git-dir="+s.Dir, "rev-parse", "--verify", "--quiet", ref)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// command is a line in a push: ref goes from old to new.
type command struct{ old, new, ref string }

// commit is id, or "" for the ID that stands for no commit.
func commit(id string) string {
	if id == zeroID {
		return ""
	}
	return id
}

// readCommands reads the first part of a push, up to the flush. raw is what
// was read, so that git can be given the same.
func readCommands(in io.Reader) (raw []byte, cmds []command, sideband bool, err error) {
	for {
		var head [4]byte
		if _, err := io.ReadFull(in, head[:]); err != nil {
			return nil, nil, false, err
		}
		raw = append(raw, head[:]...)
		n, err := strconv.ParseUint(string(head[:]), 16, 16)
		if err != nil {
			return nil, nil, false, err
		}
		if n == 0 {
			return raw, cmds, sideband, nil
		}
		if n < 4 || len(raw)+int(n) > maxCommands {
			return nil, nil, false, errors.New("invalid length")
		}
		line := make([]byte, n-4)
		if _, err := io.ReadFull(in, line); err != nil {
			return nil, nil, false, err
		}
		raw = append(raw, line...)
		text, caps, _ := strings.Cut(string(line), "\x00")
		for _, c := range strings.Fields(caps) {
			sideband = sideband || c == "side-band-64k"
		}
		text = strings.TrimSuffix(text, "\n")
		if strings.HasPrefix(text, "shallow ") {
			continue
		}
		f := strings.SplitN(text, " ", 3)
		if len(f) != 3 || len(f[0]) != len(zeroID) || len(f[1]) != len(zeroID) {
			// Among them signed pushes, which the server does not offer.
			return nil, nil, false, errors.New("invalid command")
		}
		cmds = append(cmds, command{old: f[0], new: f[1], ref: f[2]})
	}
}

// refusal is the answer to a push that is not carried out.
func refusal(cmds []command, reason string, sideband bool) string {
	var b strings.Builder
	b.WriteString(pkt("unpack ok\n"))
	for _, c := range cmds {
		b.WriteString(pkt("ng " + c.ref + " " + reason + "\n"))
	}
	b.WriteString("0000")
	if !sideband {
		return b.String()
	}
	var out strings.Builder
	for rest := b.String(); rest != ""; {
		n := min(len(rest), 60000)
		out.WriteString(pkt("\x01" + rest[:n]))
		rest = rest[n:]
	}
	return out.String() + "0000"
}

// pkt is a line in git's protocol: the length in four hexadecimal digits first.
func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// limited keeps the first bytes and drops the rest.
type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.left -= n
	if _, err := l.w.Write(p[:n]); err != nil {
		return 0, err
	}
	return len(p), nil
}
