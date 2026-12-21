package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor/dirfile"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
)

// reconciler is what the reconciliation needs from the plan engine.
type reconciler interface {
	Reconcile(plan.Change) ([]string, error)
	States(ids []string) map[string]plan.Status
	AffectedTitles(plan.Change) []string
}

// The reconciliation's states.
const (
	avstKor        = "running"
	avstKlar       = "done"
	avstMisslyckad = "failed"
	avstAvvisad    = "rejected"
	avstErsatt     = "superseded"
)

// avstamning is a reconciliation against a version of foretaget.yaml.
type avstamning struct {
	Commit     string          `json:"commit"`
	Rubrik     string          `json:"rubrik"`
	Forfattare string          `json:"forfattare"`
	Start      time.Time       `json:"start"`
	Slut       time.Time       `json:"slut,omitzero"`
	Andringar  []miljo.Andring `json:"andringar"`
	Steg       []string        `json:"steg"`
	Tillstand  string          `json:"tillstand"`
	Fel        string          `json:"fel,omitempty"`
}

// avstamningar are the latest reconciliations, newest first.
type avstamningar struct {
	mu    sync.Mutex
	lista []*avstamning
	// larmat is the commit whose error has already been logged, so the same
	// error does not raise an alert every minute.
	larmat string
}

func (a *avstamningar) add(x *avstamning) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lista = append([]*avstamning{x}, a.lista...)
	if len(a.lista) > 20 {
		a.lista = a.lista[:20]
	}
}

func (a *avstamningar) update(x *avstamning, fn func(*avstamning)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn(x)
}

func (a *avstamningar) snapshot() []avstamning {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]avstamning, 0, len(a.lista))
	for _, x := range a.lista {
		out = append(out, *x)
	}
	return out
}

// Kick asks the reconciliation to look for a new version on main.
func (m *miljoStore) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// RunAvstamning reconciles every time main changes (ADR 0022).
func (m *miljoStore) RunAvstamning(ctx context.Context) {
	for {
		m.reconcileOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-time.After(time.Minute):
		}
	}
}

// desired gives the desired environment: the file on main, or nil if there is
// none.
func (env *Env) desired(ctx context.Context) *miljo.Foretaget {
	if env.Miljo == nil {
		return nil
	}
	f, head, err := env.Miljo.current(ctx)
	if err != nil || head == "" {
		return nil
	}
	return f
}

// change makes a change in the plan from the difference between two versions.
func change(old, cur *miljo.Foretaget, changes []miljo.Andring) plan.Change {
	c := plan.Change{Answers: map[string]string{}}
	for _, fl := range miljo.Svar {
		if fl.Get(old) != fl.Get(cur) {
			c.Answers[fl.Fraga] = fl.Get(cur)
		}
	}
	for _, a := range changes {
		c.Paths = append(c.Paths, a.Sokvag)
	}
	return c
}

// reconcileOnce reconciles against main if main has changed since the last
// reconciliation, and waits until the affected steps are done.
func (m *miljoStore) reconcileOnce(ctx context.Context) {
	if m.eng == nil {
		return
	}
	head, err := m.repo.Head(ctx, miljo.Gren)
	if err != nil {
		return
	}
	last, err := m.repo.Head(ctx, miljo.Avstamd)
	if errors.Is(err, miljo.ErrTomt) {
		// The repo was created from the conductor's state, so main is the environment.
		_ = m.repo.SetRef(ctx, miljo.Avstamd, head)
		return
	}
	if err != nil || head == last {
		return
	}
	rec := &avstamning{Commit: head, Start: m.now(), Tillstand: avstKor, Andringar: []miljo.Andring{}, Steg: []string{}}
	if log, _ := m.repo.Log(ctx, head, 1); len(log) == 1 {
		rec.Rubrik, rec.Forfattare = log[0].Rubrik, log[0].Forfattare
	}
	fail := func(state, msg string) {
		m.avst.update(rec, func(a *avstamning) { a.Tillstand, a.Fel, a.Slut = state, msg, m.now() })
		m.avst.mu.Lock()
		first := m.avst.larmat != head
		m.avst.larmat = head
		m.avst.mu.Unlock()
		if first {
			m.log.Error("reconciliation failed", "commit", head[:12], "error", msg)
		}
	}
	cur, err := m.repo.Load(ctx, head)
	if err != nil {
		if m.avst.alreadyFailed(head) {
			return
		}
		m.avst.add(rec)
		fail(avstAvvisad, err.Error())
		return
	}
	old, err := m.repo.Load(ctx, last)
	if err != nil {
		old = miljo.Ny()
	}
	changes := miljo.Diff(old, cur)
	rec.Andringar = append(rec.Andringar, changes...)
	if fixed := miljo.Fasta(changes); len(fixed) > 0 {
		if m.avst.alreadyFailed(head) {
			return
		}
		m.avst.add(rec)
		var names []string
		for _, f := range fixed {
			names = append(names, f.Sokvag)
		}
		fail(avstAvvisad, fmt.Sprintf("%s cannot be changed in a running environment without reinstalling. Go back to an earlier version on the Environment page.", strings.Join(names, ", ")))
		return
	}
	m.avst.add(rec)
	m.log.Info("reconciliation starting", "commit", head[:12], "changes", len(changes))

	// The backup time is read by the scheduling and has no step.
	if old.Backup.Klockslag != cur.Backup.Klockslag && m.env.Backup != nil && cur.Backup.Klockslag != "" {
		if err := m.env.Backup.SetSchedule(cur.Backup.Klockslag); err != nil {
			fail(avstMisslyckad, "the backup time: "+err.Error())
			return
		}
	}
	// The VPN devices have no step either: a device removed from the file is
	// removed from the VPN.
	if err := m.env.removeVPNDevices(ctx, old, cur); err != nil {
		fail(avstMisslyckad, err.Error())
		return
	}
	ids, err := m.eng.Reconcile(change(old, cur, changes))
	if err != nil {
		fail(avstMisslyckad, err.Error())
		return
	}
	var titles []string
	for _, st := range m.eng.States(ids) {
		titles = append(titles, st.Title)
	}
	slices.Sort(titles)
	m.avst.update(rec, func(a *avstamning) { a.Steg = append(a.Steg, titles...) })

	for {
		if h, err := m.repo.Head(ctx, miljo.Gren); err == nil && h != head && !m.planCommits(ctx, head, h) {
			// A newer version is reconciled instead, with all changes since the last
			// reconciled one.
			m.avst.update(rec, func(a *avstamning) { a.Tillstand, a.Slut = avstErsatt, m.now() })
			return
		}
		done, failed := true, ""
		for _, st := range m.eng.States(ids) {
			switch st.State {
			case plan.Done:
			case plan.Failed:
				done = false
				failed = st.Title + ": " + st.Error
			default:
				done = false
			}
		}
		if done {
			break
		}
		if failed != "" && rec.Tillstand == avstKor {
			// The steps can be rerun from the plan; if they succeed the reconciliation is done.
			fail(avstMisslyckad, failed)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.poll):
		}
	}
	if err := m.repo.SetRef(ctx, miljo.Avstamd, head); err != nil {
		fail(avstMisslyckad, err.Error())
		return
	}
	m.avst.update(rec, func(a *avstamning) { a.Tillstand, a.Fel, a.Slut = avstKlar, "", m.now() })
	m.log.Info("reconciliation done", "commit", head[:12], "steps", strings.Join(titles, ", "))
	// The firewall's state after a rerun router is the new correct one.
	for _, id := range ids {
		if id == "router" {
			m.loadAvvikelser()
			m.drift.mu.Lock()
			m.drift.baseFW = map[string]string{}
			m.saveAvvikelserLocked()
			m.drift.mu.Unlock()
		}
	}
	m.CheckSoon()
	// If the plan has made its own commits meanwhile, they are reconciled on their own.
	m.Kick()
}

// planCommits is true if all commits after from up to to are the plan's own,
// that is the conductor's state after a finished step. They change nothing
// that needs rerunning, so the reconciliation of from does not need to start
// over for them; otherwise a step just rerun would run again for every step
// the plan finishes.
func (m *miljoStore) planCommits(ctx context.Context, from, to string) bool {
	log, err := m.repo.Log(ctx, to, 100)
	if err != nil {
		return false
	}
	for _, c := range log {
		if c.Hash == from {
			return true
		}
		if c.Epost != dirigentenForfattare.Epost || len(c.Foraldrar) != 1 {
			return false
		}
	}
	return false
}

func (a *avstamningar) alreadyFailed(commit string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.larmat == commit
}

// applyUsers is the step that makes the directory's users and groups as in
// foretaget.yaml.
func (env *Env) applyUsers(ctx context.Context, sc *plan.StepContext) error {
	f := env.desired(ctx)
	if f == nil {
		sc.Progress(1, "no company description yet; the users are added under Users")
		return nil
	}
	d, err := env.Katalog.Directory()
	if err != nil {
		return err
	}
	// The LDAP step is done when the workload runs, which can be a moment
	// before its admin API listens (e2e saw "connection refused" here).
	users, err := d.Users(ctx)
	if err != nil {
		if err := waitFor(ctx, time.Minute, func() error {
			var lerr error
			users, lerr = d.Users(ctx)
			return lerr
		}); err != nil {
			return err
		}
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return err
	}
	// A file without users and groups does not empty a directory that has them:
	// it is almost always a file not filled in yet.
	if len(f.Anvandare) == 0 && len(f.Grupper) == 0 && (len(users) > 0 || len(groups) > 0) {
		sc.Progress(1, "foretaget.yaml has no users; the directory is left as it is")
		return nil
	}
	n, err := dirfile.Apply(ctx, d, f, users, groups)
	if err != nil {
		return err
	}
	if env.Phones != nil {
		for _, u := range users {
			if slices.ContainsFunc(f.Anvandare, func(a miljo.Anvandare) bool { return a.Anvandarnamn == u.UID }) {
				continue
			}
			if err := env.Phones.RemoveUser(ctx, u.UID); err != nil {
				return fmt.Errorf("removing the VPN devices of the deleted user %s: %w", u.UID, err)
			}
		}
	}
	sc.Progress(1, fmt.Sprintf("the directory matches foretaget.yaml (%d changes)", n))
	return nil
}

// editMain makes one commit on main, under the repo's lock. change gets the
// file on main and gives the new file and the commit message; the new file
// must be a valid company description. With reconciled, a commit on top of a
// main that was already reconciled is marked reconciled too, because the
// environment already has its state.
func (m *miljoStore) editMain(ctx context.Context, who miljo.Forfattare, reconciled bool, change func(cur []byte) ([]byte, string, error)) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	head, err := m.repo.Head(ctx, miljo.Gren)
	if err != nil {
		return "", err
	}
	cur, err := m.repo.Read(ctx, head)
	if err != nil {
		return "", err
	}
	next, msg, err := change(cur)
	if err != nil {
		return "", err
	}
	if _, err := miljo.Parse(next); err != nil {
		return "", err
	}
	avst, _ := m.repo.Head(ctx, miljo.Avstamd)
	c, err := m.repo.Commit(ctx, miljo.Gren, head, next, who, msg, m.now())
	if err != nil {
		return "", err
	}
	if reconciled && avst == head {
		if err := m.repo.SetRef(ctx, miljo.Avstamd, c); err != nil {
			return "", err
		}
	}
	return c, nil
}

// backa makes a new commit with the file as it was in an earlier commit. It
// is reconciled like any other change.
func (m *miljoStore) backa(ctx context.Context, commit string, who miljo.Forfattare) (string, error) {
	b, err := m.repo.Read(ctx, commit)
	if err != nil {
		return "", err
	}
	if _, err := miljo.Parse(b); err != nil {
		return "", err
	}
	rubrik := commit[:min(12, len(commit))]
	if log, _ := m.repo.Log(ctx, commit, 1); len(log) == 1 {
		rubrik += " (" + log[0].Rubrik + ")"
	}
	c, err := m.editMain(ctx, who, false, func([]byte) ([]byte, string, error) { return b, "Go back to " + rubrik, nil })
	if err != nil {
		return "", err
	}
	m.Kick()
	m.KickRemote()
	return c, nil
}

// avstamningAPI is the API for the reconciliations and Revert on the Environment page.
func (m *miljoStore) avstamningAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/miljo/avstamningar", func(w http.ResponseWriter, r *http.Request) {
		head, _ := m.repo.Head(r.Context(), miljo.Gren)
		last, _ := m.repo.Head(r.Context(), miljo.Avstamd)
		httpjson.Write(w, http.StatusOK, map[string]any{"main": head, "avstamd": last, "lista": m.avst.snapshot(),
			"gitserver": m.remote.snapshot()})
	})
	mux.HandleFunc("POST /api/miljo/backa", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Commit string `json:"commit"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil || !commitRE.MatchString(body.Commit) {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid commit"})
			return
		}
		c, err := m.backa(r.Context(), body.Commit, m.author(user(r)))
		if err != nil {
			httpjson.Write(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]string{"commit": c})
	})
	mux.HandleFunc("POST /api/miljo/avstam", func(w http.ResponseWriter, _ *http.Request) {
		m.Kick()
		w.WriteHeader(http.StatusAccepted)
	})
}
