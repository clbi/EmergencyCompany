package plan

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// counter counts how many times each step has run and with which answers.
type counter struct {
	mu   sync.Mutex
	runs map[string][]string
}

func (c *counter) add(id, v string) {
	c.mu.Lock()
	c.runs[id] = append(c.runs[id], v)
	c.mu.Unlock()
}

func (c *counter) get(id string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.runs[id])
}

func reconcilePlan(c *counter) []Step {
	return []Step{
		{ID: "foretag", Title: "The company", Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "company.name", Prompt: "Namn?"})
			c.add("foretag", v)
			return err
		}},
		{ID: "router", Title: "Router", DependsOn: []string{"foretag"}, Reads: []string{"brandvagg"}, Run: func(context.Context, *StepContext) error {
			c.add("router", "")
			return nil
		}},
		{ID: "dns", Title: "DNS", DependsOn: []string{"router"}, Reads: []string{"dns"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "company.name"})
			c.add("dns", v)
			return err
		}},
		{ID: "ldap", Title: "Katalog", DependsOn: []string{"router"}, Run: func(context.Context, *StepContext) error {
			c.add("ldap", "")
			return nil
		}},
		{ID: "anvandare", Title: "Users", DependsOn: []string{"ldap"}, Reads: []string{"anvandare", "grupper"}, Run: func(context.Context, *StepContext) error {
			c.add("anvandare", "")
			return nil
		}},
	}
}

func runUntilDone(t *testing.T, e *Engine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileRunsOnlyAffectedSteps(t *testing.T) {
	c := &counter{runs: map[string][]string{}}
	e, err := New(reconcilePlan(c), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The answer is in the file: the question is never asked.
	e.Preset(map[string]string{"company.name": "Contoso"})
	runUntilDone(t, e)

	// A user changes: only the step that reads the users is rerun.
	ch := Change{Paths: []string{"anvandare.anna"}}
	if got := strings.Join(e.AffectedTitles(ch), ","); got != "Users" {
		t.Fatalf("affected = %s", got)
	}
	ids, err := e.Reconcile(ch)
	if err != nil || strings.Join(ids, ",") != "anvandare" {
		t.Fatalf("reconcile: %v %v", ids, err)
	}
	runUntilDone(t, e)
	// A DNS record changes.
	if _, err := e.Reconcile(Change{Paths: []string{"dns.poster.intranat A 10.20.0.50"}}); err != nil {
		t.Fatal(err)
	}
	runUntilDone(t, e)
	for id, want := range map[string]int{"foretag": 1, "router": 1, "ldap": 1, "anvandare": 2, "dns": 2} {
		if n := len(c.get(id)); n != want {
			t.Errorf("%s ran %d times, want %d", id, n, want)
		}
	}

	// A changed answer reruns the step that asked the question and the steps that read
	// it, with the new answer and without asking.
	ids, err = e.Reconcile(Change{Answers: map[string]string{"company.name": "Fabrikam"}, Paths: []string{"company.name"}})
	if err != nil || strings.Join(ids, ",") != "foretag,dns" {
		t.Fatalf("reconcile: %v %v", ids, err)
	}
	runUntilDone(t, e)
	if got := c.get("dns"); got[len(got)-1] != "Fabrikam" {
		t.Errorf("dns fick %v", got)
	}
	if got := c.get("foretag"); strings.Join(got, ",") != "Contoso,Fabrikam" {
		t.Errorf("foretag fick %v", got)
	}
	if n := len(c.get("router")); n != 1 {
		t.Errorf("the router was rerun")
	}
	// No change: nothing is rerun.
	if ids := e.Affected(Change{Answers: map[string]string{"company.name": "Fabrikam"}}); len(ids) != 0 {
		t.Errorf("unchanged answer gave %v", ids)
	}
}

// A step waiting for an answer that comes in the file gets the answer at once.
func TestReconcileAnswersOpenQuestion(t *testing.T) {
	c := &counter{runs: map[string][]string{}}
	e, err := New(reconcilePlan(c), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- e.Run(ctx)
	}()
	waitState(t, e, "foretag", Asking)
	if _, err := e.Reconcile(Change{Answers: map[string]string{"company.name": "Contoso"}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := c.get("dns"); len(got) == 0 || got[len(got)-1] != "Contoso" {
		t.Errorf("dns fick %v", got)
	}
	if ids := e.Affected(Change{Answers: map[string]string{"company.name": "X"}}); strings.Join(ids, ",") != "foretag,dns" {
		t.Errorf("affected = %v", ids)
	}
}

func TestRerun(t *testing.T) {
	c := &counter{runs: map[string][]string{}}
	e, err := New(reconcilePlan(c), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Preset(map[string]string{"company.name": "Contoso"})
	runUntilDone(t, e)
	if err := e.Rerun([]string{"router"}); err != nil {
		t.Fatal(err)
	}
	runUntilDone(t, e)
	if n := len(c.get("router")); n != 2 {
		t.Errorf("the router ran %d times", n)
	}
	if n := len(c.get("dns")); n != 1 {
		t.Errorf("dns ran %d times", n)
	}
	if err := e.Rerun([]string{"does-not-exist"}); err == nil {
		t.Error("unknown step was accepted")
	}
}
