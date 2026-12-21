package plan

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// counter räknar hur många gånger varje steg körts och med vilka svar.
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
		{ID: "foretag", Title: "Företaget", Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "foretag.namn", Prompt: "Namn?"})
			c.add("foretag", v)
			return err
		}},
		{ID: "router", Title: "Router", DependsOn: []string{"foretag"}, Reads: []string{"brandvagg"}, Run: func(context.Context, *StepContext) error {
			c.add("router", "")
			return nil
		}},
		{ID: "dns", Title: "DNS", DependsOn: []string{"router"}, Reads: []string{"dns"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "foretag.namn"})
			c.add("dns", v)
			return err
		}},
		{ID: "ldap", Title: "Katalog", DependsOn: []string{"router"}, Run: func(context.Context, *StepContext) error {
			c.add("ldap", "")
			return nil
		}},
		{ID: "anvandare", Title: "Användare", DependsOn: []string{"ldap"}, Reads: []string{"anvandare", "grupper"}, Run: func(context.Context, *StepContext) error {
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
	// Svaret finns i filen: frågan ställs aldrig.
	e.Preset(map[string]string{"foretag.namn": "Contoso"})
	runUntilDone(t, e)

	// En användare ändras: bara steget som läser användarna körs om.
	ch := Change{Paths: []string{"anvandare.anna"}}
	if got := strings.Join(e.AffectedTitles(ch), ","); got != "Användare" {
		t.Fatalf("berörda = %s", got)
	}
	ids, err := e.Reconcile(ch)
	if err != nil || strings.Join(ids, ",") != "anvandare" {
		t.Fatalf("reconcile: %v %v", ids, err)
	}
	runUntilDone(t, e)
	// En DNS-post ändras.
	if _, err := e.Reconcile(Change{Paths: []string{"dns.poster.intranat A 10.20.0.50"}}); err != nil {
		t.Fatal(err)
	}
	runUntilDone(t, e)
	for id, want := range map[string]int{"foretag": 1, "router": 1, "ldap": 1, "anvandare": 2, "dns": 2} {
		if n := len(c.get(id)); n != want {
			t.Errorf("%s kördes %d gånger, vill ha %d", id, n, want)
		}
	}

	// Ett ändrat svar kör om steget som ställde frågan och stegen som läst
	// det, med det nya svaret och utan att fråga.
	ids, err = e.Reconcile(Change{Answers: map[string]string{"foretag.namn": "Fabrikam"}, Paths: []string{"foretag.namn"}})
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
		t.Errorf("routern kördes om")
	}
	// Ingen ändring: inget körs om.
	if ids := e.Affected(Change{Answers: map[string]string{"foretag.namn": "Fabrikam"}}); len(ids) != 0 {
		t.Errorf("oförändrat svar gav %v", ids)
	}
}

// Ett steg som väntar på ett svar som kommer i filen får svaret direkt.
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
	if _, err := e.Reconcile(Change{Answers: map[string]string{"foretag.namn": "Contoso"}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := c.get("dns"); len(got) == 0 || got[len(got)-1] != "Contoso" {
		t.Errorf("dns fick %v", got)
	}
	if ids := e.Affected(Change{Answers: map[string]string{"foretag.namn": "X"}}); strings.Join(ids, ",") != "foretag,dns" {
		t.Errorf("berörda = %v", ids)
	}
}

func TestRerun(t *testing.T) {
	c := &counter{runs: map[string][]string{}}
	e, err := New(reconcilePlan(c), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Preset(map[string]string{"foretag.namn": "Contoso"})
	runUntilDone(t, e)
	if err := e.Rerun([]string{"router"}); err != nil {
		t.Fatal(err)
	}
	runUntilDone(t, e)
	if n := len(c.get("router")); n != 2 {
		t.Errorf("routern kördes %d gånger", n)
	}
	if n := len(c.get("dns")); n != 1 {
		t.Errorf("dns kördes %d gånger", n)
	}
	if err := e.Rerun([]string{"finns-inte"}); err == nil {
		t.Error("okänt steg godtogs")
	}
}
