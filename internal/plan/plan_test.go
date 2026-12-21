package plan

import (
	"context"
	"errors"
	"path/filepath"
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
		t.Fatalf("körde %v", r.order)
	}
	if r.index("natverk") > r.index("dns") || r.index("dns") > r.index("ldap") || r.index("natverk") > r.index("dhcp") {
		t.Fatalf("fel ordning: %v", r.order)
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
		"okänt beroende": {r.step("a", "x")},
		"dubblett":       {r.step("a"), r.step("a")},
		"cykel":          {r.step("a", "b"), r.step("b", "c"), r.step("c", "a")},
	}
	for name, steps := range cases {
		if _, err := New(steps, nil, nil); err == nil {
			t.Errorf("%s: väntade fel", name)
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
		t.Fatalf("väntade ErrFailed, fick %v", err)
	}
	snap := e.Snapshot()
	if snap[0].State != Failed || snap[0].Error != "port upptagen" || snap[1].State != Pending || snap[2].State != Done {
		t.Fatalf("oväntat tillstånd: %+v", snap)
	}

	// Med WaitForRetry ska Run vänta och fortsätta efter Retry.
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
		t.Fatal("Run fortsatte inte efter Retry")
	}
	if r.index("ldap") < 0 {
		t.Fatal("ldap kördes inte")
	}
}

func TestQuestionsAndResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	asked := 0
	var mu sync.Mutex
	steps := func() []Step {
		return []Step{
			{ID: "domän", Run: func(ctx context.Context, sc *StepContext) error {
				sc.Progress(0.5, "frågar efter domän")
				v, err := sc.Ask(ctx, Question{ID: "domännamn", Prompt: "Företagets domännamn?", Validate: func(s string) error {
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
					return errors.New("fel svar: " + v)
				}
				return nil
			}},
			{ID: "dns", DependsOn: []string{"domän"}, Run: func(ctx context.Context, sc *StepContext) error {
				<-ctx.Done() // blir avbrutet för att simulera omstart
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

	// Vänta på frågan.
	var q *Question
	for q == nil {
		select {
		case ev := <-events:
			if ev.Step.State == Asking {
				q = ev.Step.Question
			}
		case <-time.After(5 * time.Second):
			t.Fatal("ingen fråga ställdes")
		}
	}
	if err := e.Answer(q.ID, ""); err == nil {
		t.Fatal("tomt svar godtogs")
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
		t.Fatalf("väntade context.Canceled, fick %v", err)
	}

	// "Omstart": dns ska köras om, domän ska vara klar och svaret sparat.
	ran := make(chan struct{})
	s2 := steps()
	s2[1].Run = func(context.Context, *StepContext) error { close(ran); return nil }
	e2, err := New(s2, FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := e2.Snapshot()
	if snap[0].State != Done || snap[1].State != Pending {
		t.Fatalf("fel återupptaget tillstånd: %+v", snap)
	}
	if e2.Answers()["domännamn"] != "exempel.se" {
		t.Fatal("svaret sparades inte")
	}
	if err := e2.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-ran
	if asked != 1 {
		t.Fatalf("domän kördes %d gånger", asked)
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
				return errors.New("frågan ligger kvar efter att steget dragit tillbaka den")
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
		t.Fatal("en indragen fråga gick att besvara")
	}
}

// En dirigent med svenskt GUI sparade tillstånden på svenska.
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
		t.Errorf("tillstånd = %v", st)
	}
}
