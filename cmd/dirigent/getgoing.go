package main

// Getting going from a collected package (ADR 0029): one press loads the
// package, answers what it can of the plan and puts the people in the
// directory. If the directory is not running yet, the rest is done when it is.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/csvimport"
	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

const getGoingFile = "get-going.json"

// goingAccounts are what became of a package's users.
type goingAccounts struct {
	Created []useradmin.ImportResult `json:"created"`
	Failed  []useradmin.ImportResult `json:"failed"`
	// Existing is how many were in the directory already.
	Existing int `json:"existing"`
	// Gone are in the directory but not in the package, for example people
	// who have left since the last time. They are left alone.
	Gone []string `json:"gone"`
}

// goingState is saved until the initial passwords have been taken care of,
// so that a restart of the conductor neither forgets the users nor loses
// the passwords.
type goingState struct {
	// Waiting is true until the users are in the directory.
	Waiting bool `json:"waiting"`
	// By is who pressed the button.
	By       company.Author `json:"by"`
	Error    string         `json:"error,omitempty"`
	Accounts *goingAccounts `json:"accounts,omitempty"`
}

type getGoing struct {
	env    *Env
	log    *slog.Logger
	wake   chan struct{}
	retry  time.Duration
	mu     sync.Mutex
	state  *goingState
	saveTo string
}

func openGetGoing(env *Env, log *slog.Logger) (*getGoing, error) {
	g := &getGoing{env: env, log: log, wake: make(chan struct{}, 1), retry: 10 * time.Second, saveTo: filepath.Join(env.StateDir, getGoingFile)}
	b, err := os.ReadFile(g.saveTo)
	if errors.Is(err, fs.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return nil, err
	}
	return g, json.Unmarshal(b, &g.state)
}

func (g *getGoing) set(s *goingState) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s == nil {
		if err := os.Remove(g.saveTo); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else if err := writeSecretJSON(g.saveTo, s); err != nil {
		return err
	}
	g.state = s
	return nil
}

func (g *getGoing) get() *goingState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state
}

var errPasswordsLeft = errors.New("take care of the initial passwords from last time first; they are shown at the top of the page")

// start gets going from the package that has just been loaded.
func (g *getGoing) start(who company.Author) error {
	b := g.env.Export.get()
	if b == nil {
		return errors.New("no package is loaded")
	}
	// The questions the package answers are not asked. Those already answered
	// keep their answers.
	answers := exportAnswers(b)
	if p, ok := g.env.Plan.(interface {
		Preset(map[string]string)
		Answer(question, value string) error
	}); ok {
		p.Preset(answers)
		for _, q := range []string{conductor.QCompanyName, conductor.QDomain} {
			if v := answers[q]; v != "" {
				_ = p.Answer(q, v) // fails when the question is not open right now
			}
		}
	}
	if g.env.stepDone("dns") {
		if err := g.env.rerun([]string{"dns"}); err != nil {
			return err
		}
	}
	if err := g.set(&goingState{Waiting: true, By: who}); err != nil {
		return err
	}
	select {
	case g.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run puts the users in the directory as soon as it is running.
func (g *getGoing) Run(ctx context.Context) {
	for {
		again := g.once(ctx)
		var timer <-chan time.Time
		if again {
			timer = time.After(g.retry)
		}
		select {
		case <-ctx.Done():
			return
		case <-g.wake:
		case <-timer:
		}
	}
}

// once does what is left, and says whether to try again.
func (g *getGoing) once(ctx context.Context) bool {
	s := g.get()
	if s == nil || !s.Waiting {
		return false
	}
	// The step before has made the directory match foretaget.yaml.
	if !g.env.stepDone("anvandare") {
		return true
	}
	acc, err := g.importUsers(ctx, s.By)
	if acc == nil {
		if s.Error != err.Error() {
			g.log.Warn("the users in the package are not in the directory yet", "error", err)
			next := *s
			next.Error = err.Error()
			if err := g.set(&next); err != nil {
				g.log.Error("could not save", "error", err)
			}
		}
		return true
	}
	next := &goingState{By: s.By, Accounts: acc}
	if err != nil {
		next.Error = err.Error()
	}
	if err := g.set(next); err != nil {
		g.log.Error("the initial passwords could not be saved", "error", err)
	}
	g.log.Info("users from the package added", "created", len(acc.Created), "failed", len(acc.Failed), "existing", acc.Existing)
	return false
}

// importUsers adds the package's users. The accounts are nil when nothing
// was done and it is worth trying again.
func (g *getGoing) importUsers(ctx context.Context, who company.Author) (*goingAccounts, error) {
	b := g.env.Export.get()
	if b == nil {
		return &goingAccounts{}, errors.New("the package was removed before the users were added")
	}
	d, err := g.env.Directory.Directory()
	if err != nil {
		return nil, err
	}
	have, err := d.Users(ctx)
	if err != nil {
		return nil, err
	}
	acc := &goingAccounts{Created: []useradmin.ImportResult{}, Failed: []useradmin.ImportResult{}, Gone: []string{}}
	people := export.ImportableUsers(b)
	if len(people) == 0 {
		return acc, nil
	}
	data, err := export.UsersCSV(b)
	if err != nil {
		return acc, err
	}
	rows, err := csvimport.Parse(bytes.NewReader(data), g.env.savedAnswer(conductor.QDomain))
	if err != nil {
		return acc, err
	}
	inPackage := map[string]bool{}
	var fresh []csvimport.Row
	for _, r := range rows {
		inPackage[r.UID] = true
		if slices.ContainsFunc(have, func(u ldap.User) bool { return u.UID == r.UID }) {
			acc.Existing++
		} else {
			fresh = append(fresh, r)
		}
	}
	for _, u := range have {
		if !inPackage[u.UID] && !u.Disabled {
			acc.Gone = append(acc.Gone, u.UID)
		}
	}
	res, err := useradmin.Import(ctx, d, fresh)
	for _, r := range res {
		if r.Password != "" {
			acc.Created = append(acc.Created, r)
		}
		if r.Error != "" {
			acc.Failed = append(acc.Failed, r)
		}
	}
	if err != nil && len(acc.Created) == 0 {
		return nil, err
	}
	// The directory follows foretaget.yaml, so the new users go in there too.
	if g.env.Env != nil {
		_, serr := g.env.Env.Sync(ctx, who)
		err = errors.Join(err, serr)
	}
	return acc, err
}

// done forgets the initial passwords.
func (g *getGoing) done(w http.ResponseWriter, _ *http.Request) {
	if s := g.get(); s != nil && s.Waiting {
		httpjson.Error(w, http.StatusConflict, errors.New("the users are not in the directory yet"))
		return
	}
	if err := g.set(nil); err != nil {
		httpjson.Error(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
