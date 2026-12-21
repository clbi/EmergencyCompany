package main

import "sync"

// fakePlan is a plan with fixed answers and done steps that records reruns.
type fakePlan struct {
	mu      sync.Mutex
	answers map[string]string
	done    map[string]bool
	reran   []string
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
