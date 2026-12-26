package main

// Change proposals (ADR 0045): someone changes company.yaml in a branch or in
// the GUI, the conductor checks it, and an administrator merges it to main.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/githttp"
	"github.com/clbi/emergencycompany/internal/httpjson"
)

const (
	proposalsFile = "proposals.json"
	// proposalRefs keeps the last version of each finished proposal. Clients do
	// not see it.
	proposalRefs  = "refs/ec/proposals/"
	maxTitle      = 200
	maxText       = 10000
	maxComments   = 500
	maxOpen       = 100
	maxShownDiff  = 256 << 10
	proposalOpen  = "open"
	proposalMerge = "merged"
	proposalClose = "closed"
)

type proposalComment struct {
	By   string    `json:"by"`
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// proposal is a change proposal. While it is open its content is the branch;
// after that it is Head.
type proposal struct {
	Number      int       `json:"number"`
	Branch      string    `json:"branch"`
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Author      string    `json:"author"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
	State       string    `json:"state"`
	// Closed and ClosedBy also say when and by whom it was merged.
	Closed   time.Time `json:"closed,omitzero"`
	ClosedBy string    `json:"closedBy,omitempty"`
	Head     string    `json:"head"`
	// Base is where main was when it was finished, and Commit what it became there.
	Base     string            `json:"base,omitempty"`
	Commit   string            `json:"commit,omitempty"`
	Comments []proposalComment `json:"comments"`
}

func (p proposal) ref() string { return "refs/heads/" + p.Branch }

type proposals struct {
	path string
	mu   sync.Mutex
	list []proposal // the oldest first, numbered from 1
}

func openProposals(stateDir string) (*proposals, error) {
	ps := &proposals{path: filepath.Join(stateDir, proposalsFile)}
	b, err := os.ReadFile(ps.path)
	if errors.Is(err, fs.ErrNotExist) {
		return ps, nil
	}
	if err != nil {
		return nil, err
	}
	return ps, json.Unmarshal(b, &ps.list)
}

func (ps *proposals) all() []proposal {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return slices.Clone(ps.list)
}

func (ps *proposals) get(n int) (proposal, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if n < 1 || n > len(ps.list) {
		return proposal{}, false
	}
	return ps.list[n-1], true
}

// change changes the proposal n. Nothing is changed if fn or the save fails.
func (ps *proposals) change(n int, fn func(*proposal) error) (proposal, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if n < 1 || n > len(ps.list) {
		return proposal{}, errNoProposal
	}
	p := ps.list[n-1]
	p.Comments = slices.Clone(p.Comments)
	if err := fn(&p); err != nil {
		return proposal{}, err
	}
	list := slices.Clone(ps.list)
	list[n-1] = p
	if err := replaceSecretJSON(ps.path, list); err != nil {
		return proposal{}, err
	}
	ps.list = list
	return p, nil
}

// add adds the proposal that make returns for the next number.
func (ps *proposals) add(create func(n int) (proposal, error)) (proposal, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	open := 0
	for _, p := range ps.list {
		if p.State == proposalOpen {
			open++
		}
	}
	if open >= maxOpen {
		return proposal{}, fmt.Errorf("%w: there are already %d open proposals", errRefused, open)
	}
	p, err := create(len(ps.list) + 1)
	if err != nil {
		return proposal{}, err
	}
	p.Number, p.State, p.Comments = len(ps.list)+1, proposalOpen, []proposalComment{}
	list := append(slices.Clone(ps.list), p)
	if err := replaceSecretJSON(ps.path, list); err != nil {
		return proposal{}, err
	}
	ps.list = list
	return p, nil
}

func (ps *proposals) openOn(branch string) (proposal, bool) {
	for _, p := range ps.all() {
		if p.Branch == branch && p.State == proposalOpen {
			return p, true
		}
	}
	return proposal{}, false
}

var (
	errNoProposal = errors.New("the proposal does not exist")
	// errRefused is something the person can do something about.
	errRefused      = errors.New("not possible")
	errNotOpen      = fmt.Errorf("%w: the proposal is no longer open", errRefused)
	errNewer        = fmt.Errorf("%w: the proposal has been changed since you opened it. Look at the new version first", errRefused)
	errNoDifference = fmt.Errorf("%w: it changes nothing", errRefused)
)

// plainText removes what could make text look like something else in a log or
// a commit message.
func plainText(s string, limit int, lines bool) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && lines:
			return r
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > limit {
		s = strings.TrimSpace(string(r[:limit-1])) + "…"
	}
	return s
}

// pushed follows what someone has pushed: a new branch becomes a proposal, and
// a removed one closes it. It gives what the person sees in git.
func (m *envStore) pushed(ctx context.Context, user string, updates []githttp.Update) []string {
	var lines []string
	for _, u := range updates {
		p, open := m.proposals.openOn(u.Branch)
		var err error
		switch {
		case u.New == "" && open:
			if p, err = m.finish(ctx, p, proposalClose, user, u.Old); err == nil {
				lines = append(lines, fmt.Sprintf("Change proposal #%d is closed.", p.Number))
			}
		case u.New == "":
		case open:
			p, err = m.proposals.change(p.Number, func(p *proposal) error {
				p.Head, p.Updated = u.New, m.now()
				return nil
			})
			if err == nil {
				lines = append(lines, m.tellAbout(ctx, p, "is updated")...)
			}
		case m.repo.IsAncestor(ctx, u.New, company.Branch):
			lines = append(lines, "The branch "+u.Branch+" has nothing that is not on main, so there is no change proposal yet.")
		default:
			p, err = m.proposals.add(func(int) (proposal, error) {
				p := proposal{Branch: u.Branch, Title: u.Branch, Author: user, Created: m.now(), Updated: m.now(), Head: u.New}
				if log, err := m.repo.Log(ctx, u.New, 1); err == nil && len(log) == 1 {
					if t := plainText(log[0].Subject, maxTitle, false); t != "" {
						p.Title = t
					}
					p.Description = plainText(log[0].Message, maxText, true)
				}
				return p, nil
			})
			if err == nil {
				lines = append(lines, m.tellAbout(ctx, p, "is created")...)
			}
		}
		if err != nil {
			m.log.Error("the pushed branch did not become a change proposal", "branch", u.Branch, "by", user, "error", err)
			lines = append(lines, "The branch "+u.Branch+" is saved, but: "+err.Error())
		}
	}
	return lines
}

func (m *envStore) tellAbout(ctx context.Context, p proposal, what string) []string {
	g := m.reviewCommit(ctx, p.Head)
	lines := []string{"", fmt.Sprintf("Change proposal #%d %s: %s", p.Number, what, g.Description)}
	for _, x := range g.Problems {
		for l := range strings.Lines(x) {
			lines = append(lines, "  "+strings.TrimSpace(l))
		}
	}
	if s, err := m.env.savedSite(ctx, false); err == nil {
		if _, gui, err := m.env.conductorAddr(s); err == nil {
			lines = append(lines, "  "+gui+"/miljo.html?proposal="+strconv.Itoa(p.Number))
		}
	}
	return append(lines, "")
}

// finish marks p as merged or closed. head is the last version.
func (m *envStore) finish(ctx context.Context, p proposal, state, user, head string) (proposal, error) {
	base, _ := m.repo.Head(ctx, company.Branch)
	if err := m.repo.SetRef(ctx, proposalRefs+strconv.Itoa(p.Number), head); err != nil {
		return p, err
	}
	return m.proposals.change(p.Number, func(p *proposal) error {
		p.State, p.ClosedBy, p.Closed, p.Head, p.Base = state, user, m.now(), head, base
		return nil
	})
}

// openProposal gives an open proposal and its branch's commit. head, if set, is
// the version the person has seen.
func (m *envStore) openProposal(ctx context.Context, n int, head string) (proposal, string, error) {
	p, ok := m.proposals.get(n)
	if !ok {
		return p, "", errNoProposal
	}
	if p.State != proposalOpen {
		return p, "", errNotOpen
	}
	at, err := m.repo.Head(ctx, p.ref())
	if err != nil {
		return p, "", fmt.Errorf("the branch %s is gone", p.Branch)
	}
	if head != "" && head != at {
		return p, at, errNewer
	}
	return p, at, nil
}

// merge brings the proposal into main as one commit with its author. head is
// the version the person has seen.
func (m *envStore) merge(ctx context.Context, n int, head, user string) (proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, at, err := m.openProposal(ctx, n, head)
	if err != nil {
		return p, err
	}
	g := m.reviewCommit(ctx, at)
	switch {
	case !g.OK:
		return p, fmt.Errorf("%w: %s", errRefused, g.Description)
	case len(g.Changes) == 0:
		return p, errNoDifference
	}
	main, err := m.repo.Head(ctx, company.Branch)
	if err != nil {
		return p, err
	}
	// A push at the same time either gets in first, and stops the merge here,
	// or finds the branch gone.
	if err := m.repo.RemoveRef(ctx, p.ref(), at); err != nil {
		return p, errNewer
	}
	msg := p.Title + "\n\n"
	if p.Description != "" {
		msg += p.Description + "\n\n"
	}
	msg += "- " + strings.Join(g.Changes, "\n- ") + fmt.Sprintf("\n\nChange proposal #%d, merged by %s.", p.Number, user)
	c, err := m.repo.Commit(ctx, company.Branch, main, g.file, m.author(p.Author), msg, m.now())
	if err != nil {
		if rerr := m.repo.SetRef(ctx, p.ref(), at); rerr != nil {
			m.log.Error("the proposal's branch could not be put back", "branch", p.Branch, "commit", at, "error", rerr)
		}
		return p, err
	}
	// Whoever merges can change the company's whole IT, so socd raises an alert.
	m.log.Info("environment changed by a proposal", "by", user, "commit", c[:12], "proposal", p.Number, "change", p.Title)
	m.Kick()
	if err := m.repo.SetRef(ctx, proposalRefs+strconv.Itoa(p.Number), at); err != nil {
		m.log.Error("the merged proposal's last version could not be kept", "proposal", p.Number, "error", err)
	}
	return m.proposals.change(p.Number, func(p *proposal) error {
		p.State, p.ClosedBy, p.Closed, p.Head, p.Base, p.Commit = proposalMerge, user, m.now(), at, main, c
		return nil
	})
}

func (m *envStore) closeProposal(ctx context.Context, n int, user string) (proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, at, err := m.openProposal(ctx, n, "")
	if at == "" && err != nil {
		return p, err
	}
	if p, err = m.finish(ctx, p, proposalClose, user, at); err != nil {
		return p, err
	}
	if err := m.repo.RemoveRef(ctx, p.ref(), at); err != nil {
		m.log.Warn("the closed proposal's branch could not be removed", "branch", p.Branch, "error", err)
	}
	return p, nil
}

type proposalRequest struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	File        string `json:"file"`
	// Base is the commit the file was made from; for an existing proposal, its
	// last version.
	Base string `json:"base"`
}

// propose makes a proposal from a file edited in the GUI.
func (m *envStore) propose(ctx context.Context, req proposalRequest, user string) (proposal, error) {
	title, text := plainText(req.Title, maxTitle, false), plainText(req.Description, maxText, true)
	if title == "" {
		return proposal{}, fmt.Errorf("%w: write what the change is about", errRefused)
	}
	if !m.repo.IsAncestor(ctx, req.Base, company.Branch) {
		return proposal{}, fmt.Errorf("%w: the file does not come from main", errRefused)
	}
	g := m.review(ctx, req.Base, []byte(req.File))
	if g.file != nil && len(g.Changes) == 0 {
		return proposal{}, errNoDifference
	}
	return m.proposals.add(func(n int) (proposal, error) {
		p := proposal{Branch: "proposal-" + strconv.Itoa(n), Title: title, Description: text, Author: user, Created: m.now(), Updated: m.now()}
		// Someone may have pushed a branch with that name.
		for i := 2; ; i++ {
			if _, err := m.repo.Head(ctx, p.ref()); err != nil {
				break
			}
			p.Branch = fmt.Sprintf("proposal-%d-%d", n, i)
		}
		var err error
		p.Head, err = m.repo.Branch(ctx, p.Branch, req.Base, []byte(req.File), m.author(user), title, m.now())
		return p, err
	})
}

// editProposal puts a new version of the file in the proposal.
func (m *envStore) editProposal(ctx context.Context, n int, req proposalRequest, user string) (proposal, error) {
	p, at, err := m.openProposal(ctx, n, req.Base)
	if err != nil {
		return p, err
	}
	if old, err := m.repo.Read(ctx, at); err == nil && string(old) == req.File {
		return p, errNoDifference
	}
	c, err := m.repo.Commit(ctx, p.Branch, at, []byte(req.File), m.author(user), "Change company.yaml in the GUI", m.now())
	if err != nil {
		return p, errNewer
	}
	return m.proposals.change(n, func(p *proposal) error {
		p.Head, p.Updated = c, m.now()
		return nil
	})
}

// proposalView is a proposal with the conductor's check of it.
type proposalView struct {
	proposal
	Review *review `json:"review,omitempty"`
	// File and Diff are only in the answer about a single proposal.
	File *string `json:"file,omitempty"`
	Diff string  `json:"diff,omitempty"`
}

func (m *envStore) viewProposal(ctx context.Context, p proposal, whole bool) proposalView {
	v := proposalView{proposal: p}
	base := p.Base
	if p.State == proposalOpen {
		if at, err := m.repo.Head(ctx, p.ref()); err == nil {
			v.Head = at
		}
		g := m.reviewCommit(ctx, v.Head)
		v.Review, base = &g, company.Branch
	}
	if !whole {
		v.Comments = nil
		return v
	}
	if n, err := m.repo.Size(ctx, v.Head); err != nil || n > maxFile {
		return v
	}
	if b, err := m.repo.Read(ctx, v.Head); err == nil {
		s := string(b)
		v.File = &s
	}
	if from, err := m.repo.MergeBase(ctx, base, v.Head); err == nil {
		if d, err := m.repo.DiffFile(ctx, from, v.Head); err == nil {
			if len(d) > maxShownDiff {
				d = strings.ToValidUTF8(d[:maxShownDiff], "") + "\n… the rest is left out"
			}
			v.Diff = d
		}
	}
	return v
}

// proposalsAPI is the API for the change proposals and the access keys on the
// Environment page.
func (m *envStore) proposalsAPI(mux *http.ServeMux, user func(*http.Request) string) {
	fail := func(w http.ResponseWriter, err error) {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, errNoProposal):
			code = http.StatusNotFound
		case errors.Is(err, errRefused):
			code = http.StatusConflict
		}
		httpjson.Error(w, code, err)
	}
	read := func(w http.ResponseWriter, r *http.Request, v any) bool {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*maxFile)).Decode(v); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return false
		}
		return true
	}
	readFile := func(w http.ResponseWriter, r *http.Request, req *proposalRequest) bool {
		if !read(w, r, req) {
			return false
		}
		if !commitRE.MatchString(req.Base) || len(req.File) > maxFile {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return false
		}
		return true
	}
	// answer writes the proposal as it is now.
	answer := func(w http.ResponseWriter, r *http.Request, p proposal, err error) {
		if err != nil {
			fail(w, err)
			return
		}
		httpjson.Write(w, http.StatusOK, m.viewProposal(r.Context(), p, true))
	}
	number := func(r *http.Request) int { n, _ := strconv.Atoi(r.PathValue("n")); return n }

	mux.HandleFunc("GET /api/miljo/proposals", func(w http.ResponseWriter, r *http.Request) {
		// The open ones, and the latest of the others.
		out, done := []proposalView{}, 0
		for _, p := range slices.Backward(m.proposals.all()) {
			if p.State != proposalOpen {
				if done++; done > 20 {
					continue
				}
			}
			out = append(out, m.viewProposal(r.Context(), p, false))
		}
		httpjson.Write(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /api/miljo/proposals/{n}", func(w http.ResponseWriter, r *http.Request) {
		p, ok := m.proposals.get(number(r))
		if !ok {
			fail(w, errNoProposal)
			return
		}
		answer(w, r, p, nil)
	})
	mux.HandleFunc("POST /api/miljo/proposals", func(w http.ResponseWriter, r *http.Request) {
		var req proposalRequest
		if readFile(w, r, &req) {
			p, err := m.propose(r.Context(), req, user(r))
			answer(w, r, p, err)
		}
	})
	mux.HandleFunc("POST /api/miljo/proposals/check", func(w http.ResponseWriter, r *http.Request) {
		var req proposalRequest
		if !readFile(w, r, &req) {
			return
		}
		base, err := m.repo.MergeBase(r.Context(), company.Branch, req.Base)
		if err != nil {
			fail(w, fmt.Errorf("%w: the file does not come from main", errRefused))
			return
		}
		httpjson.Write(w, http.StatusOK, m.review(r.Context(), base, []byte(req.File)))
	})
	mux.HandleFunc("PUT /api/miljo/proposals/{n}", func(w http.ResponseWriter, r *http.Request) {
		var req proposalRequest
		if readFile(w, r, &req) {
			p, err := m.editProposal(r.Context(), number(r), req, user(r))
			answer(w, r, p, err)
		}
	})
	mux.HandleFunc("POST /api/miljo/proposals/{n}/merge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Head string `json:"head"`
		}
		if !read(w, r, &req) {
			return
		}
		if !commitRE.MatchString(req.Head) {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid commit"))
			return
		}
		p, err := m.merge(context.WithoutCancel(r.Context()), number(r), req.Head, user(r))
		answer(w, r, p, err)
	})
	mux.HandleFunc("POST /api/miljo/proposals/{n}/close", func(w http.ResponseWriter, r *http.Request) {
		p, err := m.closeProposal(context.WithoutCancel(r.Context()), number(r), user(r))
		answer(w, r, p, err)
	})
	mux.HandleFunc("POST /api/miljo/proposals/{n}/comments", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		if !read(w, r, &req) {
			return
		}
		p, err := m.proposals.change(number(r), func(p *proposal) error {
			text := plainText(req.Text, maxText, true)
			if text == "" {
				return fmt.Errorf("%w: the comment is empty", errRefused)
			}
			if len(p.Comments) >= maxComments {
				return fmt.Errorf("%w: there are too many comments", errRefused)
			}
			p.Comments = append(p.Comments, proposalComment{By: user(r), At: m.now(), Text: text})
			return nil
		})
		answer(w, r, p, err)
	})

	mux.HandleFunc("GET /api/miljo/keys", func(w http.ResponseWriter, r *http.Request) {
		_, err := m.env.administrator(r.Context(), user(r))
		httpjson.Write(w, http.StatusOK, map[string]any{"url": m.env.gitURL(), "user": user(r), "canCreate": err == nil, "keys": m.keys.all()})
	})
	mux.HandleFunc("POST /api/miljo/keys", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if !read(w, r, &req) {
			return
		}
		// The code on the screen belongs to nobody, and a key always belongs to someone.
		u, err := m.env.administrator(r.Context(), user(r))
		if errors.Is(err, errNotAdmin) {
			httpjson.Error(w, http.StatusForbidden, errors.New("sign in to the conductor with your own account to create a key"))
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		name := plainText(req.Name, 60, false)
		if name == "" {
			name = "git"
		}
		key, x, err := m.keys.create(u, name)
		if err != nil {
			httpjson.Error(w, http.StatusConflict, err)
			return
		}
		m.log.Info("access key for the environment repo created", "by", u.UID, "name", name)
		httpjson.Write(w, http.StatusOK, map[string]any{"key": key, "entry": x})
	})
	mux.HandleFunc("DELETE /api/miljo/keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		x, ok, err := m.keys.remove(r.PathValue("id"))
		switch {
		case err != nil:
			fail(w, err)
		case !ok:
			httpjson.Error(w, http.StatusNotFound, errors.New("the key does not exist"))
		default:
			m.log.Info("access key for the environment repo removed", "by", user(r), "owner", x.User, "name", x.Name)
			w.WriteHeader(http.StatusNoContent)
		}
	})
}
