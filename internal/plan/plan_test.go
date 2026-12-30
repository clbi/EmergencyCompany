package plan

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu    sync.Mutex
	order []string
}

func (r *recorder) step(id string, deps ...string) Step {
	return Step{ID: id, Title: id, DependsOn: deps, Run: func(context.Context, *StepContext) error {
		r.mu.Lock()
		r.order = append(r.order, id)
		r.mu.Unlock()
		return nil
	}}
}

func (r *recorder) index(id string) int {
	for i, x := range r.order {
		if x == id {
			return i
		}
	}
	return -1
}

func TestRunsInDependencyOrder(t *testing.T) {
	r := &recorder{}
	e, err := New([]Step{
		r.step("ldap", "dns"),
		r.step("dns", "natverk"),
		r.step("dhcp", "natverk"),
		r.step("natverk"),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.order) != 4 {
		t.Fatalf("ran %v", r.order)
	}
	if r.index("natverk") > r.index("dns") || r.index("dns") > r.index("ldap") || r.index("natverk") > r.index("dhcp") {
		t.Fatalf("wrong order: %v", r.order)
	}
	for _, s := range e.Snapshot() {
		if s.State != Done || s.Progress != 1 {
			t.Fatalf("steg %s: %s %v", s.ID, s.State, s.Progress)
		}
	}
}

func TestRejectsInvalidPlans(t *testing.T) {
	r := &recorder{}
	cases := map[string][]Step{
		"unknown dependency": {r.step("a", "x")},
		"dubblett":           {r.step("a"), r.step("a")},
		"cykel":              {r.step("a", "b"), r.step("b", "c"), r.step("c", "a")},
	}
	for name, steps := range cases {
		if _, err := New(steps, nil, nil); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestFailureStopsDependentsAndRetryResumes(t *testing.T) {
	r := &recorder{}
	fail := true
	var mu sync.Mutex
	flaky := Step{ID: "dns", Run: func(context.Context, *StepContext) error {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return errors.New("port upptagen")
		}
		return nil
	}}
	e, _ := New([]Step{flaky, r.step("ldap", "dns"), r.step("ntp")}, nil, nil)
	if err := e.Run(context.Background()); !errors.Is(err, ErrFailed) {
		t.Fatalf("expected ErrFailed, got %v", err)
	}
	snap := e.Snapshot()
	if snap[0].State != Failed || snap[0].Error != "port upptagen" || snap[1].State != Pending || snap[2].State != Done {
		t.Fatalf("unexpected state: %+v", snap)
	}

	// With WaitForRetry, Run should wait and continue after Retry.
	e.WaitForRetry = true
	errc := make(chan error, 1)
	go func() { errc <- e.Run(context.Background()) }()
	mu.Lock()
	fail = false
	mu.Unlock()
	if err := e.Retry("dns"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not continue after Retry")
	}
	if r.index("ldap") < 0 {
		t.Fatal("ldap did not run")
	}
}

func TestQuestionsAndResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	asked := 0
	var mu sync.Mutex
	steps := func() []Step {
		return []Step{
			{ID: "domän", Run: func(ctx context.Context, sc *StepContext) error {
				sc.Progress(0.5, "asking for the domain")
				v, err := sc.Ask(ctx, Question{ID: "domännamn", Prompt: "The company's domain name?", Validate: func(s string) error {
					if s == "" {
						return errors.New("tomt")
					}
					return nil
				}})
				if err != nil {
					return err
				}
				mu.Lock()
				asked++
				mu.Unlock()
				if v != "exempel.se" {
					return errors.New("wrong answer: " + v)
				}
				return nil
			}},
			{ID: "dns", DependsOn: []string{"domän"}, Run: func(ctx context.Context, sc *StepContext) error {
				<-ctx.Done() // is cancelled to simulate a restart
				return ctx.Err()
			}},
		}
	}

	e, err := New(steps(), FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, unsub := e.Subscribe()
	defer unsub()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- e.Run(ctx) }()

	// Wait for the question.
	var q *Question
	for q == nil {
		select {
		case ev := <-events:
			if ev.Step.State == Asking {
				q = ev.Step.Question
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no question was asked")
		}
	}
	if err := e.Answer(q.ID, ""); err == nil {
		t.Fatal("an empty answer was accepted")
	}
	if err := e.Answer(q.ID, "exempel.se"); err != nil {
		t.Fatal(err)
	}
	for {
		ev := <-events
		if ev.Step.ID == "dns" && ev.Step.State == Running {
			break
		}
	}
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// "Restart": dns should be rerun, domän should be done and the answer saved.
	ran := make(chan struct{})
	s2 := steps()
	s2[1].Run = func(context.Context, *StepContext) error { close(ran); return nil }
	e2, err := New(s2, FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := e2.Snapshot()
	if snap[0].State != Done || snap[1].State != Pending {
		t.Fatalf("wrong resumed state: %+v", snap)
	}
	if e2.Answers()["domännamn"] != "exempel.se" {
		t.Fatal("the answer was not saved")
	}
	if err := e2.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-ran
	if asked != 1 {
		t.Fatalf("domän ran %d times", asked)
	}
}

func TestStepCanWithdrawQuestion(t *testing.T) {
	asked := make(chan struct{})
	e, err := New([]Step{{ID: "a", Run: func(ctx context.Context, sc *StepContext) error {
		qctx, cancel := context.WithCancel(ctx)
		go func() { <-asked; cancel() }()
		if _, err := sc.Ask(qctx, Question{ID: "a.kod", Prompt: "Logga in"}); !errors.Is(err, context.Canceled) {
			return err
		}
		for _, s := range sc.e.Snapshot() {
			if s.Question != nil || s.State != Running {
				return errors.New("the question remains after the step withdrew it")
			}
		}
		return nil
	}}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, cancel := e.Subscribe()
	defer cancel()
	go func() {
		for ev := range events {
			if ev.Step.Question != nil {
				close(asked)
				return
			}
		}
	}()
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.Answer("a.kod", "x"); err == nil {
		t.Fatal("a withdrawn question could be answered")
	}
}

// A conductor with a Swedish GUI saved the states in Swedish.
func TestLegacyStates(t *testing.T) {
	store := FileStore{Path: filepath.Join(t.TempDir(), "plan.json")}
	if err := store.Save(Saved{Steps: map[string]Status{"a": {ID: "a", State: "klart"}, "b": {ID: "b", State: "misslyckat"}}}); err != nil {
		t.Fatal(err)
	}
	r := &recorder{}
	e, err := New([]Step{r.step("a"), r.step("b", "a")}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]State{}
	for _, s := range e.Snapshot() {
		st[s.ID] = s.State
	}
	if st["a"] != Done || st["b"] != Failed {
		t.Errorf("state = %v", st)
	}
}

// An update can add a step that a finished step then has to take into account.
// The finished step has a higher Revision and is rerun once, after the new step.
func TestRevisionRerunsDoneStepOnce(t *testing.T) {
	store := FileStore{Path: filepath.Join(t.TempDir(), "plan.json")}
	run := func(steps func(r *recorder) []Step) []string {
		t.Helper()
		r := &recorder{}
		e, err := New(steps(r), store, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		return r.order
	}
	before := func(r *recorder) []Step { return []Step{r.step("windows"), r.step("deploy", "windows")} }
	after := func(r *recorder) []Step {
		deploy := r.step("deploy", "windows", "ubuntu")
		deploy.Revision = 1
		return []Step{r.step("windows"), r.step("ubuntu"), deploy}
	}
	for i, c := range []struct {
		steps func(r *recorder) []Step
		want  []string
	}{
		{before, []string{"windows", "deploy"}},
		{before, nil},
		{after, []string{"ubuntu", "deploy"}},
		{after, nil},
	} {
		if got := run(c.steps); !slices.Equal(got, c.want) {
			t.Errorf("start %d ran %v, want %v", i+1, got, c.want)
		}
	}
}
