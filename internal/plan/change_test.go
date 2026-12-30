package plan

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// answerer answers questions from a table that the test can change.
type answerer struct {
	mu   sync.Mutex
	vals map[string]string
}

func (a *answerer) set(id, v string) {
	a.mu.Lock()
	a.vals[id] = v
	a.mu.Unlock()
}

func (a *answerer) run(t *testing.T, e *Engine) {
	events, stop := e.Subscribe()
	t.Cleanup(stop)
	go func() {
		for ev := range events {
			q := ev.Step.Question
			if q == nil {
				continue
			}
			a.mu.Lock()
			v, ok := a.vals[q.ID]
			a.mu.Unlock()
			if ok {
				_ = e.Answer(q.ID, v)
			}
		}
	}()
}

func waitState(t *testing.T, e *Engine, id string, want State) Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, s := range e.Snapshot() {
			if s.ID == id && s.State == want {
				return s
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s blev aldrig %s: %+v", id, want, e.Snapshot())
	return Status{}
}

func TestChangeAnswerRerunsAskerAndReaders(t *testing.T) {
	var mu sync.Mutex
	used := map[string][]string{}
	record := func(step, v string) {
		mu.Lock()
		used[step] = append(used[step], v)
		mu.Unlock()
	}
	// natverk asks, vard does not read the answer, router reads it and then asks
	// about the WAN card (which nobody answers yet).
	steps := []Step{
		{ID: "natverk", Title: "Network plan", Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "network.subnet", Prompt: "Which network?", Default: "10.20.0.0/24"})
			record("natverk", v)
			return err
		}},
		{ID: "vard", Title: "Host", DependsOn: []string{"natverk"}, Run: func(context.Context, *StepContext) error { return nil }},
		{ID: "router", Title: "Router", DependsOn: []string{"vard"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "network.subnet", Prompt: "network.subnet"})
			if err != nil {
				return err
			}
			record("router", v)
			_, err = sc.Ask(ctx, Question{ID: "network.wan", Prompt: "WAN?"})
			return err
		}},
		{ID: "dns", Title: "DNS", DependsOn: []string{"router"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "network.subnet", Prompt: "network.subnet"})
			record("dns", v)
			return err
		}},
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	e, err := New(steps, FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.WaitForRetry = true
	a := &answerer{vals: map[string]string{"network.subnet": "10.30.0.0/24"}}
	a.run(t, e)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- e.Run(ctx) }()

	waitState(t, e, "router", Asking)
	got := e.AnsweredQuestions()
	if len(got) != 1 || got[0].Step != "natverk" || got[0].Prompt != "Which network?" || got[0].Blocked != "" ||
		strings.Join(got[0].Rerun, ",") != "Network plan,Router" {
		t.Fatalf("besvarade: %+v", got)
	}

	// The technician sees that the network is wrong while the router waits for the WAN card.
	a.set("network.subnet", "10.20.0.0/24")
	if err := e.ChangeAnswer("network.subnet"); err != nil {
		t.Fatal(err)
	}
	a.set("network.wan", "eth1")
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the plan did not finish: %+v", e.Snapshot())
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(used["natverk"], ",") != "10.30.0.0/24,10.20.0.0/24" ||
		strings.Join(used["router"], ",") != "10.30.0.0/24,10.20.0.0/24" ||
		strings.Join(used["dns"], ",") != "10.20.0.0/24" {
		t.Fatalf("used answers: %v", used)
	}

	// Now DNS has finished with the answer: it can no longer be changed.
	err = e.ChangeAnswer("network.subnet")
	if err == nil || !strings.Contains(err.Error(), "DNS") || !strings.Contains(err.Error(), "Router") {
		t.Fatalf("change after use: %v", err)
	}
	for _, q := range e.AnsweredQuestions() {
		if q.ID == "network.subnet" && q.Blocked == "" {
			t.Fatalf("should be blocked: %+v", q)
		}
	}

	// The origin is saved, so that answers can be changed after a restart.
	e2, err := New(steps, FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range e2.AnsweredQuestions() {
		if q.ID == "network.wan" && (q.Step != "router" || q.Blocked != "") {
			t.Fatalf("after restart: %+v", q)
		}
	}
}

func TestChangeAnswerAfterPlanIsDone(t *testing.T) {
	steps := []Step{{ID: "foretag", Title: "The company", Run: func(ctx context.Context, sc *StepContext) error {
		_, err := sc.Ask(ctx, Question{ID: "company.domain", Prompt: "Domain?"})
		return err
	}}}
	e, err := New(steps, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &answerer{vals: map[string]string{"company.domain": "wrong.se"}}
	a.run(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.ChangeAnswer("does.not.exist"); err == nil {
		t.Fatal("expected an error for an unknown question")
	}
	a.set("company.domain", "ratt.se")
	if err := e.ChangeAnswer("company.domain"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.Reopened():
	default:
		t.Fatal("Reopened did not signal")
	}
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if v := e.Answers()["company.domain"]; v != "ratt.se" {
		t.Fatalf("svar: %q", v)
	}
}

func TestChangeAnswerBlockedWhileRunning(t *testing.T) {
	release := make(chan struct{})
	steps := []Step{{ID: "a", Title: "A", Run: func(ctx context.Context, sc *StepContext) error {
		if _, err := sc.Ask(ctx, Question{ID: "q", Prompt: "Q?"}); err != nil {
			return err
		}
		<-release
		return nil
	}}}
	e, err := New(steps, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &answerer{vals: map[string]string{"q": "x"}}
	a.run(t, e)
	done := make(chan error, 1)
	go func() { done <- e.Run(context.Background()) }()
	deadline := time.Now().Add(5 * time.Second)
	for e.Answers()["q"] == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := e.ChangeAnswer("q"); err == nil || !strings.Contains(err.Error(), "working right now") {
		t.Fatalf("expected a block: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The network installation has read the answer and is done. Choosing the system
// afterwards runs the download first and then the installation.
func TestChangeAnswerRerunsDoneStepThatFollows(t *testing.T) {
	var ran []string
	steps := []Step{
		{ID: "media", Title: "Media", Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "ubuntu.download", Prompt: "Ubuntu?"})
			ran = append(ran, "media "+v)
			return err
		}},
		{ID: "deploy", Title: "Deploy", DependsOn: []string{"media"}, Follows: true, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "ubuntu.download", Prompt: "ubuntu.download"})
			ran = append(ran, "deploy "+v)
			return err
		}},
	}
	e, err := New(steps, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &answerer{vals: map[string]string{"ubuntu.download": "skip"}}
	a.run(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if q := e.AnsweredQuestions()[0]; q.Blocked != "" || strings.Join(q.Rerun, ",") != "Media,Deploy" {
		t.Fatalf("answered: %+v", q)
	}
	a.set("ubuntu.download", "yes")
	if err := e.ChangeAnswer("ubuntu.download"); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ran, ","); got != "media skip,deploy skip,media yes,deploy yes" {
		t.Fatalf("ran %s", got)
	}
}
