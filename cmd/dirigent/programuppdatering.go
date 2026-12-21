package main

// Våra program från den signerade releasen (ADR 0021): dirigenten letar
// efter en ny release varje natt och hämtar den. I underhållsfönstret får
// värdarna programmen en i taget, sedan startas tjänsterna om med den nya
// ec-svc och sist uppdaterar dirigenten sig själv.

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

// programHour är när dirigenten letar efter en ny release, efter nattens
// säkerhetsuppdateringar.
const programHour = 4

// programUpdates är den hämtade releasen.
type programUpdates struct {
	log     *slog.Logger
	dir     string
	client  *release.Client
	current string

	mu      sync.Mutex
	staged  *release.Manifest
	checked time.Time
	err     string
}

func newProgramUpdates(stateDir string, log *slog.Logger) *programUpdates {
	p := &programUpdates{log: log, dir: filepath.Join(stateDir, "program"), client: &release.Client{}, current: version.Version}
	if b, err := programuppdatering.Load(p.dir); err == nil {
		if m, err := b.Verify(""); err == nil && release.Newer(m.Version, p.current) {
			p.staged = m
		}
	}
	return p
}

// Run letar efter en ny release en kvart efter start och sedan varje natt.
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

// Check hämtar den senaste releasen om den är nyare än dirigenten.
func (p *programUpdates) Check(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	m, err := programuppdatering.Download(cctx, p.client, p.current, p.dir)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checked = time.Now()
	switch {
	case errors.Is(err, release.ErrNoKey):
		p.err = "bygget har ingen releasenyckel och uppdaterar inte sig självt"
	case err != nil:
		p.err = err.Error()
		p.log.Warn("kan inte hämta ny version av programmen", "fel", err)
	default:
		p.err = ""
		if m != nil && (p.staged == nil || p.staged.Version != m.Version) {
			p.log.Info("ny version av programmen hämtad, installeras i underhållsfönstret", "version", m.Version, "nu", p.current)
		}
		p.staged = m
	}
}

// Staged ger den hämtade releasen, om den är nyare än dirigenten.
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

// Status är det sidan Datorer visar.
func (p *programUpdates) Status() (available string, checked time.Time, errText string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.staged != nil {
		available = p.staged.Version
	}
	return available, p.checked, p.err
}
