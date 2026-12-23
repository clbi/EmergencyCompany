package main

import (
	"slices"
	"sync"

	"github.com/clbi/emergencycompany/internal/plan"
)

// fakePlan is a plan with fixed answers and done steps that records reruns.
type fakePlan struct {
	mu      sync.Mutex
	answers map[string]string
	done    map[string]bool
	reran   []string
	// used are the steps that have used each answer.
	used map[string][]string
}

func (p *fakePlan) Answers() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]string{}
	for k, v := range p.answers {
		out[k] = v
	}
	return out
}

func (p *fakePlan) Done(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done[id]
}

func (p *fakePlan) Rerun(ids []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reran = append(p.reran, ids...)
	return nil
}

func (p *fakePlan) Affected(c plan.Change) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for q, v := range c.Answers {
		if p.answers[q] != v {
			out = append(out, p.used[q]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (p *fakePlan) Reconcile(c plan.Change) ([]string, error) {
	ids := p.Affected(c)
	p.mu.Lock()
	defer p.mu.Unlock()
	for q, v := range c.Answers {
		p.answers[q] = v
	}
	p.reran = append(p.reran, ids...)
	return ids, nil
}
