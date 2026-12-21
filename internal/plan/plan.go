// Package plan är dirigentens planmotor. En plan är en graf av steg som körs i
// beroendeordning, parallellt där det går. Ett steg kan pausa och ställa en
// fråga till teknikern. Tillstånd och svar sparas så att en omstartad dirigent
// kan återuppta planen; steg som var igång körs om och måste därför vara
// idempotenta.
package plan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// State är ett stegs tillstånd.
type State string

// Tillstånd för ett steg.
const (
	Pending State = "waiting"
	Running State = "running"
	Asking  State = "waiting for answer"
	Done    State = "done"
	Failed  State = "failed"
)

// legacyStates är tillstånd som en äldre dirigent sparade på svenska.
var legacyStates = map[State]State{
	"väntar":         Pending,
	"kör":            Running,
	"väntar på svar": Asking,
	"klart":          Done,
	"misslyckat":     Failed,
}

// Step är en åtgärd i planen.
type Step struct {
	ID        string
	Title     string
	DependsOn []string
	// Reads är de delar av företagsbeskrivningen (foretaget.yaml, ADR 0022)
	// som steget läser, till exempel "dns" eller "anvandare". När de ändras
	// körs steget om vid avstämningen. Svar på frågor behöver inte stå här:
	// stegen som ställt eller läst en fråga körs om när svaret ändras.
	Reads []string
	Run   func(ctx context.Context, sc *StepContext) error
}

// Question är en fråga som ett steg ställer till teknikern.
type Question struct {
	// ID måste vara unikt i planen. Svaret sparas under detta ID.
	ID      string   `json:"id"`
	Prompt  string   `json:"prompt"`
	Help    string   `json:"help,omitempty"`
	Default string   `json:"default,omitempty"`
	Choices []string `json:"choices,omitempty"`
	// Secret gör att svaret inte sparas, till exempel för engångskoder.
	Secret bool `json:"secret,omitempty"`
	// Validate kontrollerar ett svar innan det godtas. Den körs utan lås och
	// får ta tid.
	Validate func(string) error `json:"-"`
}

// Status är ett stegs synliga tillstånd.
type Status struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	DependsOn []string  `json:"dependsOn,omitempty"`
	State     State     `json:"state"`
	Progress  float64   `json:"progress"`
	Message   string    `json:"message,omitempty"`
	Error     string    `json:"error,omitempty"`
	Question  *Question `json:"question,omitempty"`
	Started   time.Time `json:"started,omitzero"`
	Finished  time.Time `json:"finished,omitzero"`
}

// Event skickas till prenumeranter när ett steg ändras.
type Event struct {
	Step Status `json:"step"`
}

// Engine kör en plan.
type Engine struct {
	steps []Step
	byID  map[string]*Step
	store Store
	log   *slog.Logger
	// ancestors är varje stegs alla förfäder, direkta och indirekta.
	ancestors map[string][]string

	mu      sync.Mutex
	status  map[string]*Status
	answers map[string]string
	waiting map[string]chan string // fråge-ID -> väntande steg
	subs    map[chan Event]struct{}
	retry   chan struct{}
	// asked är varifrån besvarade frågor kommer, för ChangeAnswer.
	asked map[string]*Asked
	// previous är svar som ändras; de blir förslag när frågan ställs igen.
	previous map[string]string
	// cancels avbryter steg som körs, så att ChangeAnswer kan starta om dem.
	cancels map[string]context.CancelFunc
	// resetting är steg som avbryts av ChangeAnswer och ska köras om.
	resetting map[string]bool
	reopened  chan struct{}

	// WaitForRetry gör att Run väntar på Retry i stället för att returnera
	// ErrFailed när planen stannat på misslyckade steg.
	WaitForRetry bool
}

// New validerar planen och läser in sparat tillstånd från store.
func New(steps []Step, store Store, log *slog.Logger) (*Engine, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	e := &Engine{
		steps:   steps,
		byID:    map[string]*Step{},
		store:   store,
		log:     log,
		status:  map[string]*Status{},
		answers: map[string]string{},
		waiting: map[string]chan string{},
		subs:    map[chan Event]struct{}{},
		retry:   make(chan struct{}, 1),

		ancestors: map[string][]string{},
		asked:     map[string]*Asked{},
		previous:  map[string]string{},
		cancels:   map[string]context.CancelFunc{},
		resetting: map[string]bool{},
		reopened:  make(chan struct{}, 1),
	}
	for i := range steps {
		s := &steps[i]
		if s.ID == "" || s.Run == nil {
			return nil, fmt.Errorf("step %d has no ID or Run", i)
		}
		if _, dup := e.byID[s.ID]; dup {
			return nil, fmt.Errorf("step %q appears twice", s.ID)
		}
		e.byID[s.ID] = s
		e.status[s.ID] = &Status{ID: s.ID, Title: s.Title, DependsOn: s.DependsOn, State: Pending}
	}
	for _, s := range steps {
		for _, d := range s.DependsOn {
			if _, ok := e.byID[d]; !ok {
				return nil, fmt.Errorf("step %q depends on unknown step %q", s.ID, d)
			}
		}
	}
	if err := e.checkCycles(); err != nil {
		return nil, err
	}
	for _, s := range steps {
		seen := map[string]bool{}
		var walk func(id string)
		walk = func(id string) {
			for _, d := range e.byID[id].DependsOn {
				if !seen[d] {
					seen[d] = true
					e.ancestors[s.ID] = append(e.ancestors[s.ID], d)
					walk(d)
				}
			}
		}
		walk(s.ID)
	}
	if store != nil {
		saved, err := store.Load()
		if err != nil {
			return nil, fmt.Errorf("read saved state: %w", err)
		}
		for id, st := range saved.Steps {
			if cur, ok := e.status[id]; ok {
				*cur = st
				if s, ok := legacyStates[cur.State]; ok {
					cur.State = s
				}
				cur.Title, cur.DependsOn = e.byID[id].Title, e.byID[id].DependsOn
				cur.Question = nil
				if cur.State == Running || cur.State == Asking {
					cur.State = Pending // avbrutet; körs om
				}
			}
		}
		for k, v := range saved.Answers {
			e.answers[k] = v
		}
		for k, a := range saved.Asked {
			if _, ok := e.answers[k]; ok {
				a := a
				e.asked[k] = &a
			}
		}
	}
	return e, nil
}

func (e *Engine) checkCycles() error {
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var visit func(id string) error
	visit = func(id string) error {
		switch color[id] {
		case grey:
			return fmt.Errorf("the plan has a circular dependency via %q", id)
		case black:
			return nil
		}
		color[id] = grey
		for _, d := range e.byID[id].DependsOn {
			if err := visit(d); err != nil {
				return err
			}
		}
		color[id] = black
		return nil
	}
	for _, s := range e.steps {
		if err := visit(s.ID); err != nil {
			return err
		}
	}
	return nil
}

// ErrFailed returneras av Run när minst ett steg misslyckats och inget mer kan köras.
var ErrFailed = errors.New("the plan stopped at failed steps")

// Run kör planen tills alla steg är klara, tills inget mer kan köras på grund
// av misslyckade steg, eller tills ctx avbryts. Om WaitForRetry är satt väntar
// Run i stället på att ett misslyckat steg körs om via Retry.
func (e *Engine) Run(ctx context.Context) error {
	done := make(chan string)
	running := 0
	for {
		e.mu.Lock()
		var ready []*Step
		allDone, anyFailed := true, false
		for i := range e.steps {
			s := &e.steps[i]
			st := e.status[s.ID]
			if st.State != Done {
				allDone = false
			}
			if st.State == Failed {
				anyFailed = true
			}
			if st.State == Pending && e.depsDone(s) {
				st.State = Running
				st.Started = time.Now()
				st.Error, st.Message, st.Progress = "", "", 0
				ready = append(ready, s)
			}
		}
		for _, s := range ready {
			e.changedLocked(s.ID)
		}
		e.mu.Unlock()

		for _, s := range ready {
			running++
			go e.runStep(ctx, s, done)
		}
		if allDone {
			return nil
		}
		if running == 0 {
			if anyFailed && e.WaitForRetry {
				// Vänta på Retry eller avbrott.
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-e.retry:
					continue
				}
			}
			return ErrFailed
		}
		select {
		case <-done:
			running--
		case <-e.retry:
		case <-ctx.Done():
			for running > 0 {
				<-done
				running--
			}
			return ctx.Err()
		}
	}
}

// depsDone är sant när alla förfäder är klara. Normalt räcker de direkta
// beroendena, men efter ChangeAnswer kan ett tidigare steg köras om medan
// stegen efter det fortfarande är klara.
func (e *Engine) depsDone(s *Step) bool {
	for _, d := range e.ancestors[s.ID] {
		if e.status[d].State != Done {
			return false
		}
	}
	return true
}

func (e *Engine) runStep(ctx context.Context, s *Step, done chan<- string) {
	sc := &StepContext{e: e, id: s.ID, Log: e.log.With("step", s.ID)}
	sc.Log.Info("step starting")
	sctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.cancels[s.ID] = cancel
	e.mu.Unlock()
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panik: %v", r)
			}
		}()
		return s.Run(sctx, sc)
	}()
	cancel()
	e.mu.Lock()
	delete(e.cancels, s.ID)
	reset := e.resetting[s.ID]
	delete(e.resetting, s.ID)
	st := e.status[s.ID]
	st.Finished = time.Now()
	st.Question = nil
	switch {
	case reset:
		// Ett svar som steget använder har ändrats. Steget körs om.
		st.State = Pending
		st.Message, st.Error, st.Progress = "running again with the changed answer", "", 0
		sc.Log.Info("step runs again after a changed answer")
	case err != nil && ctx.Err() != nil:
		// Planen avbröts, till exempel vid avstängning. Steget körs om nästa gång.
		st.State = Pending
		st.Message = "avbrutet"
		sc.Log.Warn("step cancelled")
	case err != nil:
		st.State = Failed
		st.Error = err.Error()
		sc.Log.Error("step failed", "error", err)
	default:
		st.State = Done
		st.Progress = 1
		sc.Log.Info("step done")
	}
	e.changedLocked(s.ID)
	e.mu.Unlock()
	done <- s.ID
}

// Retry sätter ett misslyckat steg till väntande så att det körs igen.
func (e *Engine) Retry(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.status[id]
	if !ok {
		return fmt.Errorf("unknown step %q", id)
	}
	if st.State != Failed {
		return fmt.Errorf("step %q has not failed", id)
	}
	st.State = Pending
	e.changedLocked(id)
	select {
	case e.retry <- struct{}{}:
	default:
	}
	return nil
}

// Answer besvarar en öppen fråga.
func (e *Engine) Answer(questionID, value string) error {
	e.mu.Lock()
	if _, ok := e.waiting[questionID]; !ok {
		e.mu.Unlock()
		return fmt.Errorf("no open question %q", questionID)
	}
	var q Question
	var asker string
	for _, st := range e.status {
		if st.Question != nil && st.Question.ID == questionID {
			q = *st.Question
			asker = st.ID
		}
	}
	e.mu.Unlock()

	// Valideringen kan ta tid (till exempel en parning över nätet) och körs
	// därför utan lås.
	if len(q.Choices) > 0 && !contains(q.Choices, value) {
		return fmt.Errorf("the answer must be one of %v", q.Choices)
	}
	if q.Validate != nil {
		if err := q.Validate(value); err != nil {
			return err
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	ch, ok := e.waiting[questionID]
	if !ok {
		return fmt.Errorf("the question %q has already been answered", questionID)
	}
	if !q.Secret {
		e.answers[questionID] = value
		e.asked[questionID] = &Asked{Step: asker, Prompt: q.Prompt, Choices: q.Choices}
		delete(e.previous, questionID)
	}
	delete(e.waiting, questionID)
	e.saveLocked()
	ch <- value // buffrad, blockerar inte
	return nil
}

// Snapshot returnerar alla stegs status i planens ordning.
func (e *Engine) Snapshot() []Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Status, 0, len(e.steps))
	for _, s := range e.steps {
		out = append(out, e.copyStatus(s.ID))
	}
	return out
}

// Subscribe ger en kanal med ändringar. Anropa den returnerade funktionen för
// att sluta prenumerera. Långsamma prenumeranter tappar händelser men kan
// alltid läsa Snapshot.
func (e *Engine) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	e.mu.Lock()
	e.subs[ch] = struct{}{}
	e.mu.Unlock()
	return ch, func() {
		e.mu.Lock()
		if _, ok := e.subs[ch]; ok {
			delete(e.subs, ch)
			close(ch)
		}
		e.mu.Unlock()
	}
}

func (e *Engine) copyStatus(id string) Status {
	st := *e.status[id]
	if st.Question != nil {
		q := *st.Question
		st.Question = &q
	}
	return st
}

func (e *Engine) changedLocked(id string) {
	ev := Event{Step: e.copyStatus(id)}
	for ch := range e.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	e.saveLocked()
}

func (e *Engine) saveLocked() {
	if e.store == nil {
		return
	}
	snap := Saved{Steps: map[string]Status{}, Answers: map[string]string{}}
	for id := range e.status {
		snap.Steps[id] = e.copyStatus(id)
	}
	for k, v := range e.answers {
		snap.Answers[k] = v
	}
	if len(e.asked) > 0 {
		snap.Asked = map[string]Asked{}
		for k, a := range e.asked {
			c := *a
			c.Readers = append([]string(nil), a.Readers...)
			snap.Asked[k] = c
		}
	}
	if err := e.store.Save(snap); err != nil {
		e.log.Error("could not save the plan's state", "error", err)
	}
}

// StepContext ges till ett steg medan det körs.
type StepContext struct {
	e   *Engine
	id  string
	Log *slog.Logger
}

// Progress rapporterar hur långt steget kommit (0–1) och vad det gör.
func (sc *StepContext) Progress(fraction float64, message string) {
	sc.e.mu.Lock()
	defer sc.e.mu.Unlock()
	st := sc.e.status[sc.id]
	st.Progress = min(max(fraction, 0), 1)
	st.Message = message
	sc.e.changedLocked(sc.id)
}

// Ask ställer en fråga och väntar på svaret. Om frågan redan besvarats, till
// exempel före en omstart, returneras det sparade svaret direkt.
func (sc *StepContext) Ask(ctx context.Context, q Question) (string, error) {
	e := sc.e
	e.mu.Lock()
	if v, ok := e.answers[q.ID]; ok {
		if a := e.asked[q.ID]; a == nil {
			// Svaret kom från företagsbeskrivningen (Preset): det första steget
			// som frågar räknas som det som ställde frågan.
			e.asked[q.ID] = &Asked{Step: sc.id, Prompt: q.Prompt, Choices: q.Choices}
			e.saveLocked()
		} else if a.Step != sc.id && !contains(a.Readers, sc.id) {
			a.Readers = append(a.Readers, sc.id)
			e.saveLocked()
		}
		e.mu.Unlock()
		return v, nil
	}
	if v, ok := e.previous[q.ID]; ok {
		q.Default = v
	}
	if _, busy := e.waiting[q.ID]; busy {
		e.mu.Unlock()
		return "", fmt.Errorf("the question %q is already asked by another step", q.ID)
	}
	ch := make(chan string, 1)
	e.waiting[q.ID] = ch
	st := e.status[sc.id]
	st.State = Asking
	qc := q
	st.Question = &qc
	e.changedLocked(sc.id)
	e.mu.Unlock()

	select {
	case v := <-ch:
		e.mu.Lock()
		st.State = Running
		st.Question = nil
		e.changedLocked(sc.id)
		e.mu.Unlock()
		return v, nil
	case <-ctx.Done():
		// Steget kan ha avbrutit frågan själv (till exempel när det fått
		// svaret på annat sätt) och fortsätter då att köra.
		e.mu.Lock()
		delete(e.waiting, q.ID)
		if st.Question != nil && st.Question.ID == q.ID {
			st.State = Running
			st.Question = nil
			e.changedLocked(sc.id)
		}
		e.mu.Unlock()
		return "", ctx.Err()
	}
}

// Answers returnerar alla sparade svar, sorterade efter fråge-ID.
func (e *Engine) Answers() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]string, len(e.answers))
	keys := make([]string, 0, len(e.answers))
	for k := range e.answers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = e.answers[k]
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

// Answered är en besvarad fråga som teknikern kan se och kanske ändra.
type Answered struct {
	ID      string   `json:"id"`
	Prompt  string   `json:"prompt"`
	Value   string   `json:"value"`
	Choices []string `json:"choices,omitempty"`
	Step    string   `json:"step"`
	// Rerun är titlarna på stegen som körs om om svaret ändras.
	Rerun []string `json:"rerun,omitempty"`
	// Blocked säger varför svaret inte kan ändras, om det inte kan det.
	Blocked string `json:"blocked,omitempty"`
}

// AnsweredQuestions ger de sparade svaren i planens ordning, med vad som
// händer om de ändras. Hemliga svar sparas inte och syns inte.
func (e *Engine) AnsweredQuestions() []Answered {
	e.mu.Lock()
	defer e.mu.Unlock()
	order := map[string]int{}
	for i, s := range e.steps {
		order[s.ID] = i
	}
	out := []Answered{}
	for id, v := range e.answers {
		a := Answered{ID: id, Value: v, Prompt: id}
		if as := e.asked[id]; as != nil {
			a.Prompt, a.Choices, a.Step = as.Prompt, as.Choices, as.Step
		}
		affected, err := e.affectedLocked(id)
		if err != nil {
			a.Blocked = err.Error()
		}
		for _, s := range affected {
			a.Rerun = append(a.Rerun, e.title(s))
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if oi, oj := order[out[i].Step], order[out[j].Step]; oi != oj {
			return oi < oj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (e *Engine) title(id string) string {
	if s := e.byID[id]; s != nil && s.Title != "" {
		return s.Title
	}
	return id
}

// affectedLocked ger stegen som måste köras om när svaret på questionID
// ändras: steget som ställde frågan och stegen som läst svaret. Svaret kan inte
// ändras om ett annat steg redan har kört klart med det, eller om något av
// stegen arbetar just nu.
func (e *Engine) affectedLocked(questionID string) ([]string, error) {
	if _, ok := e.answers[questionID]; !ok {
		return nil, fmt.Errorf("the question %q is not answered", questionID)
	}
	a := e.asked[questionID]
	if a == nil || e.byID[a.Step] == nil {
		return nil, fmt.Errorf("the answer to %q cannot be changed: it is not known which step asked the question", questionID)
	}
	ids := append([]string{a.Step}, a.Readers...)
	var used []string
	for _, id := range ids {
		st := e.status[id]
		if st == nil {
			continue
		}
		if st.State == Running {
			return ids, fmt.Errorf("the step %q is working right now. Wait until it is done, waiting for an answer or has failed", e.title(id))
		}
		if id != a.Step && st.State == Done {
			used = append(used, e.title(id))
		}
	}
	if len(used) > 0 {
		return ids, fmt.Errorf("the answer has already been used by %s, which has finished. Change it in foretaget.yaml on the Environment page instead, and the steps run again at the reconciliation", strings.Join(used, ", "))
	}
	return ids, nil
}

// ChangeAnswer tar bort svaret på questionID så att steget som ställde frågan
// ställer den igen, med det gamla svaret som förslag. Steget och stegen som
// läst svaret körs om; steg som väntar på svar avbryts först.
func (e *Engine) ChangeAnswer(questionID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids, err := e.affectedLocked(questionID)
	if err != nil {
		return err
	}
	e.previous[questionID] = e.answers[questionID]
	delete(e.answers, questionID)
	a := e.asked[questionID]
	a.Readers = nil
	for _, id := range ids {
		st := e.status[id]
		switch st.State {
		case Asking:
			if cancel := e.cancels[id]; cancel != nil {
				e.resetting[id] = true
				cancel()
			}
		case Done, Failed:
			st.State = Pending
			st.Message, st.Error, st.Progress = "running again with the changed answer", "", 0
			st.Finished = time.Time{}
			e.changedLocked(id)
		}
	}
	e.log.Info("answer changing", "question", questionID, "steps", ids)
	e.saveLocked()
	for _, ch := range []chan struct{}{e.retry, e.reopened} {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

// Reopened signalerar när ChangeAnswer gjort om steg till väntande. En Run som
// redan returnerat (planen var klar) behöver då startas igen.
func (e *Engine) Reopened() <-chan struct{} { return e.reopened }
