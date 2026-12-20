package main

// Underhållsfönstret (ADR 0020): säkerhetsuppdateringarna installeras varje
// natt av unattended-upgrades på dirigent och värdar. Kräver en uppdatering
// omstart gör dirigenten den söndagar 05.00, en maskin i taget: övriga
// värdar först, routervärden sist bland värdarna och dirigenten allra sist.
// Ingen värd startas om medan den tar backup.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/osupdate"
)

// Tider för underhållet.
const (
	maintenanceWeekday = time.Sunday
	maintenanceHour    = 5
	// updatesStaleAfter är hur länge en maskin får gå utan
	// säkerhetsuppdateringar innan dirigenten larmar.
	updatesStaleAfter = 72 * time.Hour
)

// maintHost är det underhållet behöver av en värd (agentapi.Client).
type maintHost interface {
	Info(context.Context) (agentapi.HostInfo, error)
	Backup(context.Context) (agentapi.BackupStatus, error)
	Reboot(context.Context) error
}

// namedHost är en parad värd. Router är den först parade värden.
type namedHost struct {
	Name   string
	Router bool
	C      maintHost
}

// maintenance är underhållsfönstret.
type maintenance struct {
	log *slog.Logger
	// hosts ger de parade värdarna i parningsordning.
	hosts func() []namedHost
	// local ger dirigentens eget läge, och rebootSelf startar om den.
	local      func() agentapi.UpdateStatus
	rebootSelf func(context.Context) error
	now        func() time.Time
	// poll är hur ofta en värd frågas under omstarten, och down/up hur
	// länge den får vara på väg ner och upp; backupWait hur länge en
	// pågående backup får hålla tillbaka omstarten.
	poll, down, up, backupWait time.Duration

	mu sync.Mutex
	// warned är när dirigenten senast larmade om en maskin utan
	// säkerhetsuppdateringar, så att det sker högst en gång per dygn.
	warned map[string]time.Time
}

func newMaintenance(env *Env, log *slog.Logger) *maintenance {
	return &maintenance{
		log: log,
		hosts: func() []namedHost {
			var out []namedHost
			for i, h := range env.Hosts.List() {
				c, err := env.Hosts.Client(h.Name)
				if err != nil {
					log.Warn("underhåll: kan inte nå värden", "värd", h.Name, "fel", err)
					continue
				}
				out = append(out, namedHost{Name: h.Name, Router: i == 0, C: c})
			}
			return out
		},
		local:      func() agentapi.UpdateStatus { return osupdate.Read("/") },
		rebootSelf: osupdate.Reboot,
		now:        time.Now,
		poll:       10 * time.Second, down: 3 * time.Minute, up: 15 * time.Minute, backupWait: 2 * time.Hour,
	}
}

// nextMaintenance är nästa söndag 05.00 efter now.
func nextMaintenance(now time.Time) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), maintenanceHour, 0, 0, 0, now.Location())
	for t.Weekday() != maintenanceWeekday || !t.After(now) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// Run väntar på underhållsfönstret varje vecka och kontrollerar varje timme
// att maskinerna får sina säkerhetsuppdateringar.
func (m *maintenance) Run(ctx context.Context) {
	check := time.NewTicker(time.Hour)
	defer check.Stop()
	for {
		t := time.NewTimer(time.Until(nextMaintenance(m.now())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-check.C:
			t.Stop()
			m.CheckStale(ctx)
		case <-t.C:
			if err := m.RunOnce(ctx); err != nil {
				m.log.Error("underhållet avbröts", "fel", err)
			}
		}
	}
}

// CheckStale loggar "ingen säkerhetsuppdatering" för varje maskin som inte
// fått säkerhetsuppdateringar på tre dygn, högst en gång per dygn och
// maskin. socd larmar på raden.
func (m *maintenance) CheckStale(ctx context.Context) {
	now := m.now()
	check := func(name string, s agentapi.UpdateStatus) {
		if !osupdate.Stale(s, now, updatesStaleAfter) {
			return
		}
		m.mu.Lock()
		if m.warned == nil {
			m.warned = map[string]time.Time{}
		}
		last := m.warned[name]
		if !last.IsZero() && now.Sub(last) < 24*time.Hour {
			m.mu.Unlock()
			return
		}
		m.warned[name] = now
		m.mu.Unlock()
		senast := "aldrig"
		if !s.LastUpgrade.IsZero() {
			senast = s.LastUpgrade.Local().Format("2006-01-02 15:04")
		}
		m.log.Warn("ingen säkerhetsuppdatering", "värd", name, "senast", senast)
	}
	check("dirigent", m.local())
	for _, h := range m.hosts() {
		ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err == nil && info.Updates != nil {
			check(h.Name, *info.Updates)
		}
	}
}

// RunOnce startar om de maskiner som väntar på omstart, en i taget. En värd
// som inte kommer tillbaka stoppar underhållet, så att inte fler värdar går
// ner.
func (m *maintenance) RunOnce(ctx context.Context) error {
	hs := m.hosts()
	// Routervärden sist, eftersom de andra värdarna och dirigenten når
	// internet och varandra genom den.
	ordered := make([]namedHost, 0, len(hs))
	for _, h := range hs {
		if !h.Router {
			ordered = append(ordered, h)
		}
	}
	for _, h := range hs {
		if h.Router {
			ordered = append(ordered, h)
		}
	}
	for _, h := range ordered {
		ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err != nil {
			m.log.Warn("underhåll: värden svarar inte, hoppar över den", "värd", h.Name, "fel", err)
			continue
		}
		if info.Updates == nil || !info.Updates.RebootRequired {
			continue
		}
		if err := m.rebootHost(ctx, h, info.Updates.RebootPackages); err != nil {
			m.log.Error("omstart misslyckades", "värd", h.Name, "fel", err)
			return fmt.Errorf("%s: %w", h.Name, err)
		}
	}
	if s := m.local(); s.RebootRequired {
		m.log.Warn("dirigenten startar om efter säkerhetsuppdateringar", "paket", strings.Join(s.RebootPackages, " "))
		if err := m.rebootSelf(ctx); err != nil {
			m.log.Error("omstart misslyckades", "värd", "dirigent", "fel", err)
			return err
		}
	}
	return nil
}

// rebootHost väntar ut en pågående backup, startar om värden och väntar
// tills den svarar igen.
func (m *maintenance) rebootHost(ctx context.Context, h namedHost, pkgs []string) error {
	deadline := m.now().Add(m.backupWait)
	for {
		bctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		b, err := h.C.Backup(bctx)
		cancel()
		if err != nil || b.State != agentapi.BackupRunning {
			break
		}
		if m.now().After(deadline) {
			return errors.New("backupen blev inte klar; värden startas om nästa söndag")
		}
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
	}
	m.log.Warn("startar om värden efter säkerhetsuppdateringar", "värd", h.Name, "paket", strings.Join(pkgs, " "))
	before, _ := h.C.Info(ctx)
	if err := h.C.Reboot(ctx); err != nil {
		return err
	}
	// Vänta tills värden har gått ner, eller redan kommit upp utan att
	// längre vänta på omstart, och sedan tills den svarar igen.
	wentDown := false
	end := m.now().Add(m.down)
	for !wentDown && m.now().Before(end) {
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err != nil || info.Updates == nil || !info.Updates.RebootRequired {
			wentDown = true
		}
	}
	if !wentDown {
		return errors.New("värden startade inte om")
	}
	end = m.now().Add(m.up)
	for m.now().Before(end) {
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err == nil && (info.Updates == nil || !info.Updates.RebootRequired) {
			m.log.Info("värden är igång efter omstarten", "värd", h.Name, "version", info.Version, "förut", before.Version)
			return nil
		}
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
	}
	return fmt.Errorf("värden svarade inte inom %s efter omstarten", m.up)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
