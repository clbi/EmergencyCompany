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

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// reconciler är det avstämningen behöver av planmotorn.
type reconciler interface {
	Reconcile(plan.Change) ([]string, error)
	States(ids []string) map[string]plan.Status
	AffectedTitles(plan.Change) []string
}

// Avstämningens tillstånd.
const (
	avstKor        = "running"
	avstKlar       = "done"
	avstMisslyckad = "failed"
	avstAvvisad    = "rejected"
	avstErsatt     = "superseded"
)

// avstamning är en avstämning mot en version av foretaget.yaml.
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

// avstamningar är de senaste avstämningarna, nyast först.
type avstamningar struct {
	mu    sync.Mutex
	lista []*avstamning
	// larmat är commiten vars fel redan loggats, så att samma fel inte
	// larmas varje minut.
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

// Kick ber avstämningen titta efter en ny version på main.
func (m *miljoStore) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// RunAvstamning stämmer av varje gång main ändras (ADR 0022).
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

// desired ger den önskade miljön: filen på main, eller nil om det inte finns
// någon.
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

// change gör en ändring i planen av skillnaden mellan två versioner.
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

// reconcileOnce stämmer av mot main om main ändrats sedan förra
// avstämningen, och väntar tills de berörda stegen är klara.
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
		// Repot skapades från dirigentens tillstånd, så main är miljön.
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

	// Backupens klockslag läses av schemaläggningen och har inget steg.
	if old.Backup.Klockslag != cur.Backup.Klockslag && m.env.Backup != nil && cur.Backup.Klockslag != "" {
		if err := m.env.Backup.SetSchedule(cur.Backup.Klockslag); err != nil {
			fail(avstMisslyckad, "the backup time: "+err.Error())
			return
		}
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
			// En nyare version stäms av i stället, med alla ändringar sedan
			// den senast avstämda.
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
			// Stegen kan köras om från planen; lyckas de blir avstämningen klar.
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
	// Brandväggens läge efter en omkörd router är det nya rätta.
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
	// Har planen gjort egna commits under tiden stäms de av för sig.
	m.Kick()
}

// planCommits är sant om alla commits efter from fram till to är planens
// egna, det vill säga dirigentens tillstånd efter ett klart steg. De ändrar
// inget som ska köras om, så avstämningen av from behöver inte börja om för
// dem; annars skulle ett steg som just körts om köras om igen för varje steg
// som planen blir klar med.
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

// applyUsers är steget som gör katalogens användare och grupper som i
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
	users, err := d.Users(ctx)
	if err != nil {
		return err
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return err
	}
	// En fil utan användare och grupper tömmer inte en katalog som har
	// sådana: det är nästan alltid en fil som inte fyllts i än.
	if len(f.Anvandare) == 0 && len(f.Grupper) == 0 && (len(users) > 0 || len(groups) > 0) {
		sc.Progress(1, "foretaget.yaml has no users; the directory is left as it is")
		return nil
	}
	n, err := applyDirectory(ctx, d, f, users, groups)
	if err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("the directory matches foretaget.yaml (%d changes)", n))
	return nil
}

// directory är katalogens API, som useradmin.Directory.
type directory interface {
	PutUser(ctx context.Context, u ldap.User) (ldap.User, error)
	DeleteUser(ctx context.Context, uid string) error
	PutGroup(ctx context.Context, g ldap.Group) (ldap.Group, error)
	DeleteGroup(ctx context.Context, cn string) error
}

// applyDirectory gör katalogen som f och ger antalet ändringar.
func applyDirectory(ctx context.Context, d directory, f *miljo.Foretaget, users []ldap.User, groups []ldap.Group) (int, error) {
	n := 0
	have := map[string]ldap.User{}
	for _, u := range users {
		have[u.UID] = u
	}
	members := map[string][]string{}
	want := map[string]bool{}
	for _, a := range f.Anvandare {
		want[a.Anvandarnamn] = true
		for _, g := range a.Grupper {
			members[g] = append(members[g], a.Anvandarnamn)
		}
		u := ldap.User{UID: a.Anvandarnamn, GivenName: a.Fornamn, Surname: a.Efternamn, DisplayName: a.Visningsnamn,
			Mail: a.Epost, Disabled: a.Avstangd}
		if u.DisplayName == "" {
			u.DisplayName = u.GivenName + " " + u.Surname
		}
		if old, ok := have[u.UID]; ok {
			cmp := old
			cmp.UIDNumber, cmp.PasswordHash, cmp.NTHash = 0, "", ""
			if cmp == u {
				continue
			}
		}
		if _, err := d.PutUser(ctx, u); err != nil {
			return n, fmt.Errorf("the user %s: %w", u.UID, err)
		}
		n++
	}
	haveGroup := map[string]ldap.Group{}
	for _, g := range groups {
		haveGroup[g.CN] = g
	}
	wantGroup := map[string]bool{}
	for _, g := range f.Grupper {
		wantGroup[g.Namn] = true
		m := members[g.Namn]
		slices.Sort(m)
		if old, ok := haveGroup[g.Namn]; ok {
			om := slices.Clone(old.Members)
			slices.Sort(om)
			if old.Description == g.Beskrivning && slices.Equal(om, m) {
				continue
			}
		}
		if _, err := d.PutGroup(ctx, ldap.Group{CN: g.Namn, Description: g.Beskrivning, Members: nonNil(m)}); err != nil {
			return n, fmt.Errorf("the group %s: %w", g.Namn, err)
		}
		n++
	}
	for _, u := range users {
		if !want[u.UID] {
			if err := d.DeleteUser(ctx, u.UID); err != nil {
				return n, fmt.Errorf("delete the user %s: %w", u.UID, err)
			}
			n++
		}
	}
	for _, g := range groups {
		if !wantGroup[g.CN] {
			if err := d.DeleteGroup(ctx, g.CN); err != nil {
				return n, fmt.Errorf("delete the group %s: %w", g.CN, err)
			}
			n++
		}
	}
	return n, nil
}

// backa gör en ny commit med filen som den var i en tidigare commit. Den
// stäms av som vilken ändring som helst.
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
	m.mu.Lock()
	defer m.mu.Unlock()
	head, err := m.repo.Head(ctx, miljo.Gren)
	if err != nil {
		return "", err
	}
	c, err := m.repo.Commit(ctx, miljo.Gren, head, b, who, "Go back to "+rubrik, m.now())
	if err != nil {
		return "", err
	}
	m.Kick()
	m.KickRemote()
	return c, nil
}

// avstamningAPI är avstämningarnas och Backas API på sidan Miljön.
func (m *miljoStore) avstamningAPI(mux *http.ServeMux, user func(*http.Request) string) {
	mux.HandleFunc("GET /api/miljo/avstamningar", func(w http.ResponseWriter, r *http.Request) {
		head, _ := m.repo.Head(r.Context(), miljo.Gren)
		last, _ := m.repo.Head(r.Context(), miljo.Avstamd)
		writeJSONResponse(w, http.StatusOK, map[string]any{"main": head, "avstamd": last, "lista": m.avst.snapshot(),
			"gitserver": m.remote.snapshot()})
	})
	mux.HandleFunc("POST /api/miljo/backa", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Commit string `json:"commit"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil || !commitRE.MatchString(body.Commit) {
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid commit"})
			return
		}
		c, err := m.backa(r.Context(), body.Commit, m.author(user(r)))
		if err != nil {
			writeJSONResponse(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]string{"commit": c})
	})
	mux.HandleFunc("POST /api/miljo/avstam", func(w http.ResponseWriter, _ *http.Request) {
		m.Kick()
		w.WriteHeader(http.StatusAccepted)
	})
}
