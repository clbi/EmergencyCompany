package plan

import (
	"fmt"
	"strings"
	"time"
)

// Change is a change of the company description that the plan should reconcile against
// (ADR 0022).
type Change struct {
	// Answers are new answers to the plan's questions. An empty value removes the answer,
	// so that the question is asked again.
	Answers map[string]string
	// Paths are the parts of the file that changed, for example "dns.poster" or
	// "anvandare.anna".
	Paths []string
}

// pathsOverlap is true when a change in changed concerns what read reads:
// one is the same as or lies under the other.
func pathsOverlap(read, changed string) bool {
	return read == changed || strings.HasPrefix(changed, read+".") || strings.HasPrefix(read, changed+".")
}

// Affected gives the steps that c reruns, in the plan's order: the steps that read a
// changed part of the file, and the steps that asked or read a changed answer.
func (e *Engine) Affected(c Change) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.affectedByLocked(c)
}

// AffectedTitles is like Affected but gives the steps' titles.
func (e *Engine) AffectedTitles(c Change) []string {
	ids := e.Affected(c)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, e.title(id))
	}
	return out
}

func (e *Engine) affectedByLocked(c Change) []string {
	hit := map[string]bool{}
	for q, v := range c.Answers {
		if e.answers[q] == v {
			continue
		}
		if a := e.asked[q]; a != nil {
			hit[a.Step] = true
			for _, r := range a.Readers {
				hit[r] = true
			}
		}
	}
	for _, s := range e.steps {
		for _, r := range s.Reads {
			for _, p := range c.Paths {
				if pathsOverlap(r, p) {
					hit[s.ID] = true
				}
			}
		}
	}
	var out []string
	for _, s := range e.steps {
		if hit[s.ID] {
			out = append(out, s.ID)
		}
	}
	return out
}

// Reconcile brings c into the plan: the answers are replaced and the affected steps are rerun in
// dependency order. Steps that are working or waiting for answers are cancelled and rerun.
// Steps that have not run yet are not affected beyond getting the new answers.
// It gives the affected steps.
func (e *Engine) Reconcile(c Change) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for q := range c.Answers {
		if _, busy := e.waiting[q]; busy && c.Answers[q] == "" {
			return nil, fmt.Errorf("the question %q is open and cannot be removed", q)
		}
	}
	ids := e.affectedByLocked(c)
	for q, v := range c.Answers {
		if v == "" {
			if old, ok := e.answers[q]; ok {
				e.previous[q] = old
			}
			delete(e.answers, q)
			if a := e.asked[q]; a != nil {
				a.Readers = nil
			}
			continue
		}
		e.answers[q] = v
		delete(e.previous, q)
		// A step waiting for exactly this question gets the answer at once.
		if ch, ok := e.waiting[q]; ok {
			for _, st := range e.status {
				if st.Question != nil && st.Question.ID == q {
					e.asked[q] = &Asked{Step: st.ID, Prompt: st.Question.Prompt, Choices: st.Question.Choices}
				}
			}
			delete(e.waiting, q)
			ch <- v
		}
	}
	for _, id := range ids {
		st := e.status[id]
		switch st.State {
		case Running, Asking:
			if cancel := e.cancels[id]; cancel != nil {
				e.resetting[id] = true
				cancel()
			}
		case Done, Failed:
			st.State = Pending
			st.Message, st.Error, st.Progress = "running again after a change in foretaget.yaml", "", 0
			st.Finished = time.Time{}
			e.changedLocked(id)
		}
	}
	e.log.Info("reconciliation", "steps", ids, "paths", c.Paths)
	e.saveLocked()
	for _, ch := range []chan struct{}{e.retry, e.reopened} {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return ids, nil
}

// Preset adds answers that do not already exist, for example from
// the company description when the conductor is installed from a file. The questions
// are then not asked.
func (e *Engine) Preset(answers map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	changed := false
	for q, v := range answers {
		if _, ok := e.answers[q]; !ok && v != "" {
			e.answers[q] = v
			changed = true
		}
	}
	if changed {
		e.saveLocked()
	}
}

// States gives the state of the steps ids.
func (e *Engine) States(ids []string) map[string]Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]Status{}
	for _, id := range ids {
		if _, ok := e.status[id]; ok {
			out[id] = e.copyStatus(id)
		}
	}
	return out
}

// Rerun reruns the steps ids, for example when an administrator chooses Fix
// for a deviation (ADR 0022).
func (e *Engine) Rerun(ids []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, id := range ids {
		if _, ok := e.status[id]; !ok {
			return fmt.Errorf("unknown step %q", id)
		}
	}
	for _, id := range ids {
		st := e.status[id]
		switch st.State {
		case Running, Asking:
			if cancel := e.cancels[id]; cancel != nil {
				e.resetting[id] = true
				cancel()
			}
		case Done, Failed:
			st.State = Pending
			st.Message, st.Error, st.Progress = "running again to fix a deviation", "", 0
			st.Finished = time.Time{}
			e.changedLocked(id)
		}
	}
	e.saveLocked()
	for _, ch := range []chan struct{}{e.retry, e.reopened} {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}
