package plan

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// answerer svarar på frågor från en tabell som testet kan ändra.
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
	// natverk frågar, vard läser inte svaret, router läser det och frågar
	// sedan om WAN-kortet (som ingen svarar på än).
	steps := []Step{
		{ID: "natverk", Title: "Nätverksplan", Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "natverk.subnat", Prompt: "Vilket nät?", Default: "10.20.0.0/24"})
			record("natverk", v)
			return err
		}},
		{ID: "vard", Title: "Värd", DependsOn: []string{"natverk"}, Run: func(context.Context, *StepContext) error { return nil }},
		{ID: "router", Title: "Router", DependsOn: []string{"vard"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "natverk.subnat", Prompt: "natverk.subnat"})
			if err != nil {
				return err
			}
			record("router", v)
			_, err = sc.Ask(ctx, Question{ID: "natverk.wan", Prompt: "WAN?"})
			return err
		}},
		{ID: "dns", Title: "DNS", DependsOn: []string{"router"}, Run: func(ctx context.Context, sc *StepContext) error {
			v, err := sc.Ask(ctx, Question{ID: "natverk.subnat", Prompt: "natverk.subnat"})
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
	a := &answerer{vals: map[string]string{"natverk.subnat": "10.30.0.0/24"}}
	a.run(t, e)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- e.Run(ctx) }()

	waitState(t, e, "router", Asking)
	got := e.AnsweredQuestions()
	if len(got) != 1 || got[0].Step != "natverk" || got[0].Prompt != "Vilket nät?" || got[0].Blocked != "" ||
		strings.Join(got[0].Rerun, ",") != "Nätverksplan,Router" {
		t.Fatalf("besvarade: %+v", got)
	}

	// Teknikern ser att nätet är fel medan routern väntar på WAN-kortet.
	a.set("natverk.subnat", "10.20.0.0/24")
	if err := e.ChangeAnswer("natverk.subnat"); err != nil {
		t.Fatal(err)
	}
	a.set("natverk.wan", "eth1")
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("planen blev inte klar: %+v", e.Snapshot())
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(used["natverk"], ",") != "10.30.0.0/24,10.20.0.0/24" ||
		strings.Join(used["router"], ",") != "10.30.0.0/24,10.20.0.0/24" ||
		strings.Join(used["dns"], ",") != "10.20.0.0/24" {
		t.Fatalf("använda svar: %v", used)
	}

	// Nu har DNS kört klart med svaret: det kan inte ändras längre.
	err = e.ChangeAnswer("natverk.subnat")
	if err == nil || !strings.Contains(err.Error(), "DNS") || !strings.Contains(err.Error(), "Router") {
		t.Fatalf("ändring efter användning: %v", err)
	}
	for _, q := range e.AnsweredQuestions() {
		if q.ID == "natverk.subnat" && q.Blocked == "" {
			t.Fatalf("ska vara spärrad: %+v", q)
		}
	}

	// Ursprunget sparas, så att svar kan ändras efter en omstart.
	e2, err := New(steps, FileStore{Path: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range e2.AnsweredQuestions() {
		if q.ID == "natverk.wan" && (q.Step != "router" || q.Blocked != "") {
			t.Fatalf("efter omstart: %+v", q)
		}
	}
}

func TestChangeAnswerAfterPlanIsDone(t *testing.T) {
	steps := []Step{{ID: "foretag", Title: "Företaget", Run: func(ctx context.Context, sc *StepContext) error {
		_, err := sc.Ask(ctx, Question{ID: "foretag.doman", Prompt: "Domän?"})
		return err
	}}}
	e, err := New(steps, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &answerer{vals: map[string]string{"foretag.doman": "fel.se"}}
	a.run(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.ChangeAnswer("finns.inte"); err == nil {
		t.Fatal("väntade fel för okänd fråga")
	}
	a.set("foretag.doman", "ratt.se")
	if err := e.ChangeAnswer("foretag.doman"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.Reopened():
	default:
		t.Fatal("Reopened signalerade inte")
	}
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if v := e.Answers()["foretag.doman"]; v != "ratt.se" {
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
		t.Fatalf("väntade spärr: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
