package main

// Our programs from the signed release (ADR 0021): the conductor looks
// for a new release every night and fetches it. In the maintenance window
// the hosts get the programs one at a time, then the services are restarted with the new
// ec-svc and last the conductor updates itself.

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/programuppdatering"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/version"
)

// programHour is when the conductor looks for a new release, after the night's
// security updates.
const programHour = 4

// programUpdates is the fetched release.
type programUpdates struct {
	log     *slog.Logger
	dir     string
	client  *release.Client
	current string

	mu     sync.Mutex
	staged *release.Manifest
	// kernel is the kernel in the fetched release, if it has one.
	kernel  string
	checked time.Time
	err     string
}

func newProgramUpdates(stateDir string, log *slog.Logger) *programUpdates {
	p := &programUpdates{log: log, dir: filepath.Join(stateDir, "program"), client: &release.Client{}, current: version.Version}
	if b, err := programuppdatering.Load(p.dir); err == nil {
		if m, err := b.Verify(""); err == nil && release.Newer(m.Version, p.current) {
			p.staged = m
			p.kernel = kernelOf(b)
		}
	}
	return p
}

// Run looks for a new release a quarter of an hour after start and then every night.
func (p *programUpdates) Run(ctx context.Context) {
	wait := 15 * time.Minute
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		p.Check(ctx)
		now := time.Now()
		next := time.Date(now.Year(), now.Month(), now.Day(), programHour, 15, 0, 0, now.Location())
		if !next.After(now) {
			next = next.AddDate(0, 0, 1)
		}
		wait = time.Until(next)
	}
}

// Check fetches the latest release if it is newer than the conductor.
func (p *programUpdates) Check(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	m, err := programuppdatering.Download(cctx, p.client, p.current, p.dir)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checked = time.Now()
	switch {
	case errors.Is(err, release.ErrNoKey):
		p.err = "this build has no release key and does not update itself"
	case err != nil:
		p.err = err.Error()
		p.log.Warn("cannot download a new version of the programs", "error", err)
	default:
		p.err = ""
		if m != nil && (p.staged == nil || p.staged.Version != m.Version) {
			p.log.Info("new version of the programs downloaded, installed in the maintenance window", "version", m.Version, "now", p.current)
		}
		p.staged = m
		p.kernel = ""
		if m != nil {
			if b, err := programuppdatering.Load(p.dir); err == nil {
				p.kernel = kernelOf(b)
			}
		}
	}
}

// kernelOf is the kernel's version in a fetched release, empty if it has
// no kernel.
func kernelOf(b programuppdatering.Bundle) string {
	if b.Kernel == "" {
		return ""
	}
	v, _ := programuppdatering.KernelVersion(b.Kernel)
	return v
}

// Staged gives the fetched release, if it is newer than the conductor.
func (p *programUpdates) Staged() (programuppdatering.Bundle, *release.Manifest, bool) {
	p.mu.Lock()
	m := p.staged
	p.mu.Unlock()
	if m == nil {
		return programuppdatering.Bundle{}, nil, false
	}
	b, err := programuppdatering.Load(p.dir)
	if err != nil {
		return programuppdatering.Bundle{}, nil, false
	}
	return b, m, true
}

// Status is what the Computers page shows: the fetched version and its kernel.
func (p *programUpdates) Status() (available, kernel string, checked time.Time, errText string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.staged != nil {
		available, kernel = p.staged.Version, p.kernel
	}
	return available, kernel, p.checked, p.err
}
