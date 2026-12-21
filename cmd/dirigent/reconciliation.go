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

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor/dirfile"
	"github.com/clbi/emergencycompany/internal/httpjson"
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
	reconRunning  = "running"
	reconDone     = "done"
	reconFailed   = "failed"
	reconRejected = "rejected"
	reconReplaced = "superseded"
)

// reconciliation is a reconciliation against a version of foretaget.yaml.
type reconciliation struct {
	Commit  string           `json:"commit"`
	Subject string           `json:"rubrik"`
	Author  string           `json:"forfattare"`
	Start   time.Time        `json:"start"`
	End     time.Time        `json:"slut,omitzero"`
	Changes []company.Change `json:"andringar"`
	Steps   []string         `json:"steg"`
	State   string           `json:"tillstand"`
	Errors  string           `json:"fel,omitempty"`
}

// reconciliations are the latest reconciliations, newest first.
type reconciliations struct {
	mu   sync.Mutex
	list []*reconciliation
	// alerted is the commit whose error has already been logged, so the same
	// error does not raise an alert every minute.
	alerted string
}

func (a *reconciliations) add(x *reconciliation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.list = append([]*reconciliation{x}, a.list...)
	if len(a.list) > 20 {
		a.list = a.list[:20]
	}
}

func (a *reconciliations) update(x *reconciliation, fn func(*reconciliation)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn(x)
}

func (a *reconciliations) snapshot() []reconciliation {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]reconciliation, 0, len(a.list))
	for _, x := range a.list {
		out = append(out, *x)
	}
	return out
}

// Kick asks the reconciliation to look for a new version on main.
func (m *envStore) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// RunReconciliation reconciles every time main changes (ADR 0022).
func (m *envStore) RunReconciliation(ctx context.Context) {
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
func (env *Env) desired(ctx context.Context) *company.Description {
	if env.Env == nil {
		return nil
	}
	f, head, err := env.Env.current(ctx)
	if err != nil || head == "" {
		return nil
	}
	return f
}

// change makes a change in the plan from the difference between two versions.
func change(old, cur *company.Description, changes []company.Change) plan.Change {
	c := plan.Change{Answers: map[string]string{}}
	for _, fl := range company.Answers {
		if fl.Get(old) != fl.Get(cur) {
			c.Answers[fl.Question] = fl.Get(cur)
		}
	}
	for _, a := range changes {
		c.Paths = append(c.Paths, a.Path)
	}
	return c
}

// reconcileOnce reconciles against main if main has changed since the last
// reconciliation, and waits until the affected steps are done.
func (m *envStore) reconcileOnce(ctx context.Context) {
	if m.eng == nil {
		return
	}
	head, err := m.repo.Head(ctx, company.Branch)
	if err != nil {
		return
	}
	last, err := m.repo.Head(ctx, company.Reconciled)
	if errors.Is(err, company.ErrEmpty) {
		// The repo was created from the conductor's state, so main is the environment.
		_ = m.repo.SetRef(ctx, company.Reconciled, head)
		return
	}
	if err != nil || head == last {
		return
	}
	rec := &reconciliation{Commit: head, Start: m.now(), State: reconRunning, Changes: []company.Change{}, Steps: []string{}}
	if log, _ := m.repo.Log(ctx, head, 1); len(log) == 1 {
		rec.Subject, rec.Author = log[0].Subject, log[0].Author
	}
	fail := func(state, msg string) {
		m.recon.update(rec, func(a *reconciliation) { a.State, a.Errors, a.End = state, msg, m.now() })
		m.recon.mu.Lock()
		first := m.recon.alerted != head
		m.recon.alerted = head
		m.recon.mu.Unlock()
		if first {
			m.log.Error("reconciliation failed", "commit", head[:12], "error", msg)
		}
	}
	cur, err := m.repo.Load(ctx, head)
	if err != nil {
		if m.recon.alreadyFailed(head) {
			return
		}
		m.recon.add(rec)
		fail(reconRejected, err.Error())
		return
	}
	old, err := m.repo.Load(ctx, last)
	if err != nil {
		old = company.New()
	}
	changes := company.Diff(old, cur)
	rec.Changes = append(rec.Changes, changes...)
	if fixed := company.FixedChanges(changes); len(fixed) > 0 {
		if m.recon.alreadyFailed(head) {
			return
		}
		m.recon.add(rec)
		var names []string
		for _, f := range fixed {
			names = append(names, f.Path)
		}
		fail(reconRejected, fmt.Sprintf("%s cannot be changed in a running environment without reinstalling. Go back to an earlier version on the Environment page.", strings.Join(names, ", ")))
		return
	}
	m.recon.add(rec)
	m.log.Info("reconciliation starting", "commit", head[:12], "changes", len(changes))

	// The backup time is read by the scheduling and has no step.
	if old.Backup.Time != cur.Backup.Time && m.env.Backup != nil && cur.Backup.Time != "" {
		if err := m.env.Backup.SetSchedule(cur.Backup.Time); err != nil {
			fail(reconFailed, "the backup time: "+err.Error())
			return
		}
	}
	// The VPN devices have no step either: a device removed from the file is
	// removed from the VPN.
	if err := m.env.removeVPNDevices(ctx, old, cur); err != nil {
		fail(reconFailed, err.Error())
		return
	}
	ids, err := m.eng.Reconcile(change(old, cur, changes))
	if err != nil {
		fail(reconFailed, err.Error())
		return
	}
	var titles []string
	for _, st := range m.eng.States(ids) {
		titles = append(titles, st.Title)
	}
	slices.Sort(titles)
	m.recon.update(rec, func(a *reconciliation) { a.Steps = append(a.Steps, titles...) })

	for {
		if h, err := m.repo.Head(ctx, company.Branch); err == nil && h != head && !m.planCommits(ctx, head, h) {
			// A newer version is reconciled instead, with all changes since the last
			// reconciled one.
			m.recon.update(rec, func(a *reconciliation) { a.State, a.End = reconReplaced, m.now() })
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
		if failed != "" && rec.State == reconRunning {
			// The steps can be rerun from the plan; if they succeed the reconciliation is done.
			fail(reconFailed, failed)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.poll):
		}
	}
	if err := m.repo.SetRef(ctx, company.Reconciled, head); err != nil {
		fail(reconFailed, err.Error())
		return
	}
	m.recon.update(rec, func(a *reconciliation) { a.State, a.Errors, a.End = reconDone, "", m.now() })
	m.log.Info("reconciliation done", "commit", head[:12], "steps", strings.Join(titles, ", "))
	// The firewall's state after a rerun router is the new correct one.
	for _, id := range ids {
		if id == "router" {
			m.loadDeviations()
			m.deviations.mu.Lock()
			m.deviations.baseFW = map[string]string{}
			m.saveDeviationsLocked()
			m.deviations.mu.Unlock()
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
func (m *envStore) planCommits(ctx context.Context, from, to string) bool {
	log, err := m.repo.Log(ctx, to, 100)
	if err != nil {
		return false
	}
	for _, c := range log {
		if c.Hash == from {
			return true
		}
		if c.Email != conductorAuthor.Email || len(c.Parents) != 1 {
			return false
		}
	}
	return false
}

func (a *reconciliations) alreadyFailed(commit string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.alerted == commit
}

// applyUsers is the step that makes the directory's users and groups as in
// foretaget.yaml.
func (env *Env) applyUsers(ctx context.Context, sc *plan.StepContext) error {
	f := env.desired(ctx)
	if f == nil {
		sc.Progress(1, "no company description yet; the users are added under Users")
		return nil
	}
	d, err := env.Directory.Directory()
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
	if len(f.Users) == 0 && len(f.Groups) == 0 && (len(users) > 0 || len(groups) > 0) {
		sc.Progress(1, "foretaget.yaml has no users; the directory is left as it is")
		return nil
	}
	n, err := dirfile.Apply(ctx, d, f, users, groups)
	if err != nil {
		return err
	}
	if env.Phones != nil {
		for _, u := range users {
			if slices.ContainsFunc(f.Users, func(a company.User) bool { return a.Username == u.UID }) {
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
func (m *envStore) editMain(ctx context.Context, who company.Author, reconciled bool, change func(cur []byte) ([]byte, string, error)) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	head, err := m.repo.Head(ctx, company.Branch)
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
	if _, err := company.Parse(next); err != nil {
		return "", err
	}
	avst, _ := m.repo.Head(ctx, company.Reconciled)
	c, err := m.repo.Commit(ctx, company.Branch, head, next, who, msg, m.now())
	if err != nil {
		return "", err
	}
	if reconciled && avst == head {
		if err := m.repo.SetRef(ctx, company.Reconciled, c); err != nil {
			return "", err
		}
	}
	return c, nil
}

// revert makes a new commit with the file as it was in an earlier commit. It
// is reconciled like any other change.
func (m *envStore) revert(ctx context.Context, commit string, who company.Author) (string, error) {
	b, err := m.repo.Read(ctx, commit)
	if err != nil {
		return "", err
	}
	if _, err := company.Parse(b); err != nil {
		return "", err
	}
	rubrik := commit[:min(12, len(commit))]
	if log, _ := m.repo.Log(ctx, commit, 1); len(log) == 1 {
		rubrik += " (" + log[0].Subject + ")"
	}
	c, err := m.editMain(ctx, who, false, func([]byte) ([]byte, string, error) { return b, "Go back to " + rubrik, nil })
	if err != nil {
		return "", err
	}
	m.Kick()
	m.KickRemote()
	return c, nil
}

// reconciliationAPI is the API for the reconciliations and Revert on the Environment page.
func (m *envStore) reconciliationAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/miljo/avstamningar", func(w http.ResponseWriter, r *http.Request) {
		head, _ := m.repo.Head(r.Context(), company.Branch)
		last, _ := m.repo.Head(r.Context(), company.Reconciled)
		httpjson.Write(w, http.StatusOK, map[string]any{"main": head, "avstamd": last, "lista": m.recon.snapshot(),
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
		c, err := m.revert(r.Context(), body.Commit, m.author(user(r)))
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
