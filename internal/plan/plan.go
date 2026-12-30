// Package plan is the conductor's plan engine. A plan is a graph of steps that run in
// dependency order, in parallel where possible. A step can pause and ask the
// technician a question. State and answers are saved so that a restarted conductor
// can resume the plan; steps that were running are rerun and must therefore be
// idempotent.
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

// State is a step's state.
type State string

// States of a step.
const (
	Pending State = "waiting"
	Running State = "running"
	Asking  State = "waiting for answer"
	Done    State = "done"
	Failed  State = "failed"
)

// legacyStates are states that an older conductor saved in Swedish.
var legacyStates = map[State]State{
	"väntar":         Pending,
	"kör":            Running,
	"väntar på svar": Asking,
	"klart":          Done,
	"misslyckat":     Failed,
}

// Step is an action in the plan.
type Step struct {
	ID        string
	Title     string
	DependsOn []string
	// Reads are the parts of the company description (company.yaml, ADR 0022)
	// that the step reads, for example "dns" or "anvandare". When they change
	// the step is rerun at reconciliation. Answers to questions need not be listed here:
	// the steps that asked or read a question are rerun when the answer changes.
	Reads []string
	// Revision is raised when a new version of the conductor makes the step do
	// something that an installation where it is already done also needs, for
	// example when it starts to read the answer of a new step. The step is then
	// rerun once there; otherwise a done step stays done after an update.
	Revision int
	// Follows means that the step can safely be rerun when it is done, so an
	// answer that it has read can still be changed on the Plan page.
	Follows bool
	Run     func(ctx context.Context, sc *StepContext) error
}

// Question is a question that a step asks the technician.
type Question struct {
	// ID must be unique in the plan. The answer is saved under this ID.
	ID      string   `json:"id"`
	Prompt  string   `json:"prompt"`
	Help    string   `json:"help,omitempty"`
	Default string   `json:"default,omitempty"`
	Choices []string `json:"choices,omitempty"`
	// Secret means that the answer is not saved, for example for one-time codes.
	Secret bool `json:"secret,omitempty"`
	// Validate checks an answer before it is accepted. It runs without a lock and
	// may take time.
	Validate func(string) error `json:"-"`
}

// Status is a step's visible state.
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
	// Revision is the step's Revision when it last ran.
	Revision int `json:"revision,omitempty"`
}

// Event is sent to subscribers when a step changes.
type Event struct {
	Step Status `json:"step"`
}

// Engine runs a plan.
type Engine struct {
	steps []Step
	byID  map[string]*Step
	store Store
	log   *slog.Logger
	// ancestors are each step's ancestors, direct and indirect.
	ancestors map[string][]string

	mu      sync.Mutex
	status  map[string]*Status
	answers map[string]string
	waiting map[string]chan string // question ID -> waiting step
	subs    map[chan Event]struct{}
	retry   chan struct{}
	// asked is where answered questions come from, for ChangeAnswer.
	asked map[string]*Asked
	// previous are answers being changed; they become suggestions when the question is asked again.
	previous map[string]string
	// cancels cancel running steps, so that ChangeAnswer can restart them.
	cancels map[string]context.CancelFunc
	// resetting are steps that ChangeAnswer cancels and that should be rerun.
	resetting map[string]bool
	reopened  chan struct{}

	// WaitForRetry makes Run wait for Retry instead of returning
	// ErrFailed when the plan has stopped on failed steps.
	WaitForRetry bool
}

// New validates the plan and reads saved state from store.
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
					cur.State = Pending // interrupted; is rerun
				}
				if cur.State == Done && cur.Revision < e.byID[id].Revision {
					cur.State = Pending
					cur.Message, cur.Error, cur.Progress = "running again after an update of the conductor", "", 0
					cur.Finished = time.Time{}
					e.log.Info("step runs again after an update", "step", id, "revision", e.byID[id].Revision)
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

// ErrFailed is returned by Run when at least one step has failed and nothing more can run.
var ErrFailed = errors.New("the plan stopped at failed steps")

// Run runs the plan until all steps are done, until nothing more can run because
// of failed steps, or until ctx is cancelled. If WaitForRetry is set,
// Run instead waits for a failed step to be rerun via Retry.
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
				// Wait for Retry or cancellation.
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

// depsDone is true when all ancestors are done. Normally the direct
// dependencies are enough, but after ChangeAnswer an earlier step can be rerun while
// the steps after it are still done.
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
		// An answer the step uses has changed. The step is rerun.
		st.State = Pending
		st.Message, st.Error, st.Progress = "running again with the changed answer", "", 0
		sc.Log.Info("step runs again after a changed answer")
	case err != nil && ctx.Err() != nil:
		// The plan was cancelled, for example at shutdown. The step is rerun next time.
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
		st.Revision = s.Revision
		sc.Log.Info("step done")
	}
	e.changedLocked(s.ID)
	e.mu.Unlock()
	done <- s.ID
}

// Retry sets a failed step to pending so that it runs again.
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

// Answer answers an open question.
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

	// Validation can take time (for example a pairing over the network) and therefore
	// runs without a lock.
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
	ch <- value // buffered, does not block
	return nil
}

// Snapshot returns all steps' status in the plan's order.
func (e *Engine) Snapshot() []Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Status, 0, len(e.steps))
	for _, s := range e.steps {
		out = append(out, e.copyStatus(s.ID))
	}
	return out
}

// Subscribe gives a channel with changes. Call the returned function to
// stop subscribing. Slow subscribers lose events but can
// always read Snapshot.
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

// StepContext is given to a step while it runs.
type StepContext struct {
	e   *Engine
	id  string
	Log *slog.Logger
}

// StepID is the ID of the step that runs.
func (sc *StepContext) StepID() string { return sc.id }

// Progress reports how far the step has got (0–1) and what it is doing.
func (sc *StepContext) Progress(fraction float64, message string) {
	sc.e.mu.Lock()
	defer sc.e.mu.Unlock()
	st := sc.e.status[sc.id]
	st.Progress = min(max(fraction, 0), 1)
	st.Message = message
	sc.e.changedLocked(sc.id)
}

// Ask asks a question and waits for the answer. If the question has already been answered, for
// example before a restart, the saved answer is returned at once.
func (sc *StepContext) Ask(ctx context.Context, q Question) (string, error) {
	e := sc.e
	e.mu.Lock()
	if v, ok := e.answers[q.ID]; ok {
		if a := e.asked[q.ID]; a == nil {
			// The answer came from the company description (Preset): the first step
			// that asks counts as the one that asked the question.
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
		// The step may have cancelled the question itself (for example when it got
		// the answer some other way) and then keeps running.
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

// Done says whether the step id is done.
func (e *Engine) Done(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.status[id]
	return ok && st.State == Done
}

// Answers returns all saved answers, sorted by question ID.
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

// Answered is an answered question that the technician can see and perhaps change.
type Answered struct {
	ID      string   `json:"id"`
	Prompt  string   `json:"prompt"`
	Value   string   `json:"value"`
	Choices []string `json:"choices,omitempty"`
	Step    string   `json:"step"`
	// Rerun are the titles of the steps that are rerun if the answer changes.
	Rerun []string `json:"rerun,omitempty"`
	// Blocked says why the answer cannot be changed, if it cannot.
	Blocked string `json:"blocked,omitempty"`
}

// AnsweredQuestions gives the saved answers in the plan's order, with what
// happens if they change. Secret answers are not saved and are not shown.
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

// affectedLocked gives the steps that must be rerun when the answer to questionID
// changes: the step that asked the question and the steps that read the answer. The answer cannot
// be changed if another step has already finished with it (unless that step
// has Follows), or if any of the steps is working right now.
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
		if id != a.Step && st.State == Done && !e.byID[id].Follows {
			used = append(used, e.title(id))
		}
	}
	if len(used) > 0 {
		return ids, fmt.Errorf("the answer has already been used by %s, which has finished. Change it in company.yaml on the Environment page instead, and the steps run again at the reconciliation", strings.Join(used, ", "))
	}
	return ids, nil
}

// ChangeAnswer removes the answer to questionID so that the step that asked the question
// asks it again, with the old answer as a suggestion. The step and the steps that
// read the answer are rerun; steps waiting for answers are cancelled first.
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

// Reopened signals when ChangeAnswer has turned steps back to pending. A Run that
// has already returned (the plan was done) then needs to be started again.
func (e *Engine) Reopened() <-chan struct{} { return e.reopened }
