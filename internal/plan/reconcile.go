package plan

import (
	"fmt"
	"strings"
	"time"
)

// Change är en ändring av företagsbeskrivningen som planen ska stämma av mot
// (ADR 0022).
type Change struct {
	// Answers är nya svar på planens frågor. Ett tomt värde tar bort svaret,
	// så att frågan ställs igen.
	Answers map[string]string
	// Paths är de delar av filen som ändrats, till exempel "dns.poster" eller
	// "anvandare.anna".
	Paths []string
}

// pathsOverlap är sant när en ändring i changed berör det som read läser:
// den ena är samma som eller ligger under den andra.
func pathsOverlap(read, changed string) bool {
	return read == changed || strings.HasPrefix(changed, read+".") || strings.HasPrefix(read, changed+".")
}

// Affected ger stegen som körs om av c, i planens ordning: stegen som läser en
// ändrad del av filen, och stegen som ställt eller läst ett ändrat svar.
func (e *Engine) Affected(c Change) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.affectedByLocked(c)
}

// AffectedTitles är som Affected men ger stegens titlar.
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

// Reconcile för in c i planen: svaren byts och de berörda stegen körs om i
// beroendeordning. Steg som arbetar eller väntar på svar avbryts och körs om.
// Steg som inte har körts än påverkas inte utöver att de får de nya svaren.
// Det ger de berörda stegen.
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
		// Ett steg som väntar på just den här frågan får svaret direkt.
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

// Preset lägger in svar som inte redan finns, till exempel från
// företagsbeskrivningen när dirigenten installeras från en fil. Frågorna
// ställs då inte.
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

// States ger tillståndet för stegen ids.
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

// Rerun kör om stegen ids, till exempel när en administratör väljer Rätta
// för en avvikelse (ADR 0022).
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
