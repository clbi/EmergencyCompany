package main

import "github.com/clbi/emergencycompany/internal/plan"

// planView is what the conductor's pages and background jobs need from the
// plan once it exists: the saved answers, which steps are done, and rerunning
// steps. Env.Plan is set when the plan has been created; before that, and in
// tests that don't set it, there is no plan.
type planView interface {
	Answers() map[string]string
	Done(id string) bool
	Rerun(ids []string) error
	Affected(c plan.Change) []string
	Reconcile(c plan.Change) ([]string, error)
}

// answers are the plan's saved answers; empty before the plan exists.
func (env *Env) answers() map[string]string {
	if env.Plan == nil {
		return map[string]string{}
	}
	return env.Plan.Answers()
}

// answer is one saved answer, empty when it is missing.
func (env *Env) savedAnswer(id string) string { return env.answers()[id] }

// stepDone says whether the plan has done the step. Without a plan nothing is done.
func (env *Env) stepDone(id string) bool { return env.Plan != nil && env.Plan.Done(id) }

// stepPending says whether the plan exists and has not done the step yet.
// Checks that need what a step built skip themselves while it is pending.
func (env *Env) stepPending(id string) bool { return env.Plan != nil && !env.Plan.Done(id) }

// rerun reruns steps in the plan.
func (env *Env) rerun(ids []string) error {
	if env.Plan == nil {
		return errNoPlan
	}
	return env.Plan.Rerun(ids)
}
