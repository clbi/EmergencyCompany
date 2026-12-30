package main

// Our programs from the signed release (ADR 0021): the conductor looks
// for a new release (updates.go says when) and fetches it. In the maintenance window
// the hosts get the programs one at a time, then the services are restarted with the new
// ec-svc and last the conductor updates itself.

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/version"
)

// programUpdates is the fetched release.
type programUpdates struct {
	log     *slog.Logger
	dir     string
	client  *release.Client
	current string

	// use is held while the fetched release is being replaced or installed, so
	// that the one does not pull the files away from the other.
	use sync.Mutex

	mu     sync.Mutex
	staged *release.Manifest
	// fetching is the version being fetched right now, and fetched how much of
	// its fetchSize bytes.
	fetching           string
	fetched, fetchSize int64
	// kernel is the kernel in the fetched release, if it has one.
	kernel  string
	checked time.Time
	err     string
}

func newProgramUpdates(stateDir string, log *slog.Logger) *programUpdates {
	p := &programUpdates{log: log, dir: filepath.Join(stateDir, "program"), client: &release.Client{}, current: version.Version}
	p.staged, p.kernel = p.load()
	return p
}

// load gives the fetched release and its kernel, if it is whole and newer than
// the conductor.
func (p *programUpdates) load() (*release.Manifest, string) {
	b, err := programupdate.Load(p.dir)
	if err != nil {
		return nil, ""
	}
	m, err := b.Verify(p.client.Key)
	if err != nil || !release.Newer(m.Version, p.current) {
		return nil, ""
	}
	return m, kernelOf(b)
}

// check fetches the latest release if it is newer than the conductor. The caller
// holds use.
func (p *programUpdates) check(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	m, err := programupdate.Download(cctx, p.client, p.current, p.dir, func(m *release.Manifest, done, size int64) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.fetching, p.fetched, p.fetchSize = m.Version, done, size
		// The previous one is removed to make room.
		p.staged, p.kernel = nil, ""
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	fetched := p.fetching
	p.fetching, p.fetched, p.fetchSize = "", 0, 0
	p.checked = time.Now()
	switch {
	case errors.Is(err, release.ErrNoKey):
		p.err = "this build has no release key and does not update itself"
	case err != nil:
		p.err = err.Error()
		p.log.Warn("cannot download a new version of the programs", "error", err)
		p.staged, p.kernel = p.load()
	default:
		p.err = ""
		if m != nil && fetched == m.Version {
			p.log.Info("new version of the programs downloaded", "version", m.Version, "now", p.current)
		}
		p.staged = m
		p.kernel = ""
		if m != nil {
			if b, err := programupdate.Load(p.dir); err == nil {
				p.kernel = kernelOf(b)
			}
		}
	}
}

// kernelOf is the kernel's version in a fetched release, empty if it has
// no kernel.
func kernelOf(b programupdate.Bundle) string {
	if b.Kernel == "" {
		return ""
	}
	v, _ := programupdate.KernelVersion(b.Kernel)
	return v
}

// Staged gives the fetched release, if it is newer than the conductor.
func (p *programUpdates) Staged() (programupdate.Bundle, *release.Manifest, bool) {
	p.mu.Lock()
	m := p.staged
	p.mu.Unlock()
	if m == nil {
		return programupdate.Bundle{}, nil, false
	}
	b, err := programupdate.Load(p.dir)
	if err != nil {
		return programupdate.Bundle{}, nil, false
	}
	return b, m, true
}

// Changes is what is new in the fetched release since the conductor's version,
// newest first.
func (p *programUpdates) Changes() (changes []release.Changes) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.staged != nil {
		for _, c := range p.staged.Changes {
			if release.Newer(c.Version, p.current) && len(c.Changes) > 0 {
				changes = append(changes, c)
			}
		}
	}
	return changes
}

// Fetching is the version being fetched right now, if any, and how much of it.
func (p *programUpdates) Fetching() (version string, done, size int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fetching, p.fetched, p.fetchSize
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
