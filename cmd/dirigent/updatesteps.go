package main

import (
	"slices"
	"time"
)

// A step's state in an update.
const (
	stepWaiting = "waiting"
	stepRunning = "running"
	stepDone    = "done"
	stepFailed  = "failed"
)

// updateStep is something an update does (ADR 0052).
type updateStep struct {
	// Host is where it is done, empty for the conductor.
	Host  string `json:"host,omitempty"`
	Text  string `json:"text"`
	State string `json:"state"`
	// Note is what a running step waits for, or why it failed.
	Note     string    `json:"note,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
}

// The conductor's last step. It is still running when the conductor goes down,
// and the next process finishes it.
const (
	restartConductor = "Restart the conductor"
	rebootConductor  = "Restart the conductor's machine"
)

// updateSteps are an update's steps in order. One runs at a time, those before
// it are over and those after it wait.
type updateSteps []updateStep

// next is the index of the first step that waits.
func (s updateSteps) next() int {
	if i := slices.IndexFunc(s, func(x updateStep) bool { return x.State == stepWaiting }); i >= 0 {
		return i
	}
	return len(s)
}

// replan replaces what waits on the host. What is left to do there is only
// known for certain when the step before it is done: new programs, for
// example, make services wait for a restart.
func (s *updateSteps) replan(host string, texts []string) {
	at := s.next()
	if i := slices.IndexFunc(*s, func(x updateStep) bool { return x.State == stepWaiting && x.Host == host }); i >= 0 {
		at = i
	}
	*s = slices.DeleteFunc(*s, func(x updateStep) bool { return x.State == stepWaiting && x.Host == host })
	*s = slices.Insert(*s, at, waitingSteps(host, texts)...)
}

func waitingSteps(host string, texts []string) updateSteps {
	steps := make(updateSteps, len(texts))
	for i, t := range texts {
		steps[i] = updateStep{Host: host, Text: t, State: stepWaiting}
	}
	return steps
}

// begin starts a step, also one that was not planned.
func (s *updateSteps) begin(host, text string, now time.Time) {
	at := s.next()
	*s = slices.DeleteFunc(*s, func(x updateStep) bool { return x.State == stepWaiting && x.Host == host && x.Text == text })
	*s = slices.Insert(*s, at, updateStep{Host: host, Text: text, State: stepRunning, Started: now})
}

// running is the step that runs, or nil.
func (s updateSteps) running() *updateStep {
	if i := slices.IndexFunc(s, func(x updateStep) bool { return x.State == stepRunning }); i >= 0 {
		return &s[i]
	}
	return nil
}

// finish ends the running step, if any.
func (s updateSteps) finish(err error, now time.Time) {
	r := s.running()
	if r == nil {
		return
	}
	r.State, r.Note, r.Finished = stepDone, "", now
	if err != nil {
		r.State, r.Note = stepFailed, err.Error()
	}
}

// progress is how much is over, 0 to 1.
func (s updateSteps) progress() float64 {
	if len(s) == 0 {
		return 0
	}
	over := 0
	for _, x := range s {
		if x.State == stepDone || x.State == stepFailed {
			over++
		}
	}
	return float64(over) / float64(len(s))
}

// onlyRestartLeft says whether nothing but the conductor's own restart is left,
// so that the update was done when the conductor went down.
func (s updateSteps) onlyRestartLeft() bool {
	return !slices.ContainsFunc(s, func(x updateStep) bool {
		own := x.Host == "" && (x.Text == restartConductor || x.Text == rebootConductor)
		return x.State == stepWaiting || x.State == stepRunning && !own
	})
}
