package main

// Underhållsfönstret (ADR 0021): säkerhetsuppdateringarna installeras varje
// natt av unattended-upgrades på dirigent och värdar. Kräver en uppdatering
// omstart gör dirigenten den söndagar 05.00, en maskin i taget: övriga
// värdar först, routervärden sist bland värdarna och dirigenten allra sist.
// Ingen värd startas om medan den tar backup.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/programuppdatering"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/version"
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
	Restart(context.Context, string) (agentapi.WorkloadStatus, error)
	Get(context.Context, string) (agentapi.WorkloadStatus, error)
	InstallProgram(ctx context.Context, manifest, signature []byte, programs string) (agentapi.ProgramResult, error)
	InstallKernel(ctx context.Context, manifest, signature []byte, kernel string) (agentapi.KernelResult, error)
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
	// program ger den hämtade releasen, om det finns en nyare (ADR 0021).
	// installSelf installerar den på dirigenten och restartSelf startar om
	// dirigenten med de nya programmen. Nil betyder att programmen inte
	// uppdateras.
	program     func() (programuppdatering.Bundle, *release.Manifest, bool)
	installSelf func(context.Context, programuppdatering.Bundle) error
	restartSelf func()
	// installSelfKernel lägger kärnan i releasen på plats på dirigenten
	// (issue #146); dirigenten startar sedan om. Nil betyder att kärnan inte
	// uppdateras på dirigenten.
	installSelfKernel func(context.Context, programuppdatering.Bundle) (string, error)
	// localHost är värden som kör på samma maskin som dirigenten (ADR
	// 0023), eller tom. Den startas om tillsammans med dirigenten, sist.
	localHost string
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
	localHost := ""
	if env.SammaMaskin != nil {
		localHost, _ = os.Hostname()
	}
	return &maintenance{
		localHost: localHost,
		log:       log,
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
		local:   func() agentapi.UpdateStatus { return osupdate.Read("/") },
		program: env.Programs.Staged,
		installSelf: func(ctx context.Context, b programuppdatering.Bundle) error {
			_, err := (&programuppdatering.Installer{Current: version.Version, TempDir: filepath.Join(env.StateDir, "program")}).Install(ctx, b)
			return err
		},
		installSelfKernel: func(ctx context.Context, b programuppdatering.Bundle) (string, error) {
			return (&programuppdatering.Installer{Current: version.Version, TempDir: filepath.Join(env.StateDir, "program")}).InstallKernel(ctx, b.Manifest, b.Signature, b.Kernel)
		},
		restartSelf: env.Restart,
		rebootSelf:  osupdate.Reboot,
		now:         time.Now,
		poll:        10 * time.Second, down: 3 * time.Minute, up: 15 * time.Minute, backupWait: 2 * time.Hour,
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
// fått säkerhetsuppdateringar på tre dygn, och "uppdatering misslyckades"
// för en maskin vars nya kärna inte startade, högst en gång per dygn och
// maskin. socd larmar på raderna.
func (m *maintenance) CheckStale(ctx context.Context) {
	now := m.now()
	// once säger om key inte har larmats det senaste dygnet.
	once := func(key string) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.warned == nil {
			m.warned = map[string]time.Time{}
		}
		last := m.warned[key]
		if !last.IsZero() && now.Sub(last) < 24*time.Hour {
			return false
		}
		m.warned[key] = now
		return true
	}
	check := func(name string, s agentapi.UpdateStatus) {
		if s.KernelFailed() && once(name+"/kärna") {
			m.log.Error("uppdatering misslyckades", "värd", name, "arbetslast", "kärna",
				"fel", fmt.Sprintf("kärnan %s startade inte, kör %s", s.KernelInstalled, s.Kernel))
		}
		if !osupdate.Stale(s, now, updatesStaleAfter) || !once(name) {
			return
		}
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
	var bundle programuppdatering.Bundle
	var rel *release.Manifest
	haveProgram := false
	if m.program != nil {
		bundle, rel, haveProgram = m.program()
	}
	// kver är kärnan i releasen, om den har någon (issue #146).
	kver := ""
	if haveProgram && bundle.Kernel != "" {
		v, err := programuppdatering.KernelVersion(bundle.Kernel)
		if err != nil {
			m.log.Error("uppdatering misslyckades", "värd", "dirigent", "arbetslast", "kärna", "version", rel.Version, "fel", err)
		}
		kver = v
	}
	// local är värden på samma maskin som dirigenten, och localDone att
	// den redan har lagt releasens program (även dirigentens) på plats.
	var local *namedHost
	localDone := false
	for _, h := range ordered {
		if h.Name == m.localHost {
			local = &h
		}
		ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err != nil {
			m.log.Warn("underhåll: värden svarar inte, hoppar över den", "värd", h.Name, "fel", err)
			continue
		}
		if haveProgram && release.Newer(rel.Version, info.Version) {
			if err := m.installProgram(ctx, h, bundle, rel.Version); err != nil {
				m.log.Error("uppdatering misslyckades", "värd", h.Name, "arbetslast", "vardagent", "version", rel.Version, "fel", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			// Tjänsterna med ec-svc väntar nu på omstart.
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if ni, err := h.C.Info(ictx); err == nil {
				info = ni
			}
			cancel()
		}
		if h.Name == m.localHost && haveProgram && !release.Newer(rel.Version, info.Version) {
			localDone = true
		}
		newKernel := false
		if kver != "" && needsKernel(info.Updates, kver) {
			if err := m.installKernel(ctx, h, bundle, kver); err != nil {
				m.log.Error("uppdatering misslyckades", "värd", h.Name, "arbetslast", "kärna", "version", rel.Version, "fel", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			newKernel = true
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if ni, err := h.C.Info(ictx); err == nil {
				info = ni
			}
			cancel()
		}
		if info.Updates != nil {
			for _, w := range info.Updates.PendingWorkloads {
				m.restartWorkload(ctx, h, w)
			}
		}
		if info.Updates == nil || !info.Updates.RebootRequired {
			continue
		}
		if h.Name == m.localHost {
			m.log.Info("värden startas om sist, tillsammans med dirigenten på samma maskin", "värd", h.Name)
			continue
		}
		if err := m.rebootHost(ctx, h, info.Updates.RebootPackages); err != nil {
			m.log.Error("omstart misslyckades", "värd", h.Name, "fel", err)
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		if newKernel {
			// Startade den nya kärnan inte gick systemd-boot tillbaka till
			// den förra (boot counting). Då uppdateras inga fler maskiner.
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			ni, err := h.C.Info(ictx)
			cancel()
			if err == nil && ni.Updates != nil && ni.Updates.Kernel != kver {
				err := fmt.Errorf("the kernel %s did not boot, the host is running %s", kver, ni.Updates.Kernel)
				m.log.Error("uppdatering misslyckades", "värd", h.Name, "arbetslast", "kärna", "version", rel.Version, "fel", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			m.log.Info("värden kör den nya kärnan", "värd", h.Name, "kärna", kver)
		}
	}
	if haveProgram && localDone {
		// Värdagenten på samma maskin har redan installerat programmen och
		// kärnan; dirigenten behöver bara starta om med dem.
		m.log.Warn("nya program installerade på dirigenten", "version", rel.Version, "via", m.localHost)
		if s := m.local(); !s.RebootRequired && m.restartSelf != nil {
			m.restartSelf()
			return nil
		}
	} else if haveProgram && m.installSelf != nil {
		if err := m.installSelf(ctx, bundle); err != nil && !errors.Is(err, programuppdatering.ErrNotNewer) {
			m.log.Error("uppdatering misslyckades", "värd", "dirigent", "arbetslast", "dirigent", "version", rel.Version, "fel", err)
			return err
		}
		m.log.Warn("nya program installerade på dirigenten", "version", rel.Version)
		if kver != "" && m.installSelfKernel != nil && needsKernel(ptr(m.local()), kver) {
			// En kärna som inte går att installera stoppar inte dirigentens
			// nya program; den förra kärnan används och felet larmas.
			if v, err := m.installSelfKernel(ctx, bundle); err != nil {
				m.log.Error("uppdatering misslyckades", "värd", "dirigent", "arbetslast", "kärna", "version", rel.Version, "fel", err)
			} else {
				m.log.Warn("ny kärna installerad på dirigenten", "kärna", v)
			}
		}
		if s := m.local(); !s.RebootRequired && m.restartSelf != nil {
			m.restartSelf()
			return nil
		}
	}
	if s := m.local(); s.RebootRequired {
		if local != nil {
			// Omstarten tar också med värden på samma maskin.
			if err := m.waitBackup(ctx, *local); err != nil {
				m.log.Error("omstart misslyckades", "värd", local.Name, "fel", err)
				return err
			}
		}
		m.log.Warn("dirigenten startar om efter säkerhetsuppdateringar", "paket", strings.Join(s.RebootPackages, " "))
		if err := m.rebootSelf(ctx); err != nil {
			m.log.Error("omstart misslyckades", "värd", "dirigent", "fel", err)
			return err
		}
	}
	return nil
}

// needsKernel säger om en maskin ska få kärnan kver: den kör en annan och
// har inte redan fått den. En kärna som installerats men inte startade
// installeras inte igen; CheckStale larmar om den.
func needsKernel(s *agentapi.UpdateStatus, kver string) bool {
	return s != nil && s.Kernel != "" && s.Kernel != kver && s.KernelInstalled != kver
}

func ptr[T any](v T) *T { return &v }

// installKernel skickar kärnan till värden, som lägger den på plats och
// sedan väntar på omstart.
func (m *maintenance) installKernel(ctx context.Context, h namedHost, b programuppdatering.Bundle, kver string) error {
	m.log.Info("installerar ny kärna på värden", "värd", h.Name, "kärna", kver)
	res, err := h.C.InstallKernel(ctx, b.Manifest, b.Signature, b.Kernel)
	if err != nil {
		return err
	}
	if res.Kernel != kver {
		return fmt.Errorf("the host installed the kernel %q, expected %s", res.Kernel, kver)
	}
	return nil
}

// restartWorkload skapar om en tjänst med dess nya avbild eller ec-svc och
// väntar tills den kör. En tjänst som inte startar loggas och socd larmar;
// underhållet fortsätter med nästa.
func (m *maintenance) restartWorkload(ctx context.Context, h namedHost, name string) {
	m.log.Info("startar om tjänsten med ny version", "värd", h.Name, "arbetslast", name)
	st, err := h.C.Restart(ctx, name)
	end := m.now().Add(m.up)
	for err == nil && st.State != agentapi.Running && m.now().Before(end) {
		if err = sleep(ctx, m.poll); err != nil {
			break
		}
		st, err = h.C.Get(ctx, name)
	}
	if err == nil && st.State != agentapi.Running {
		err = fmt.Errorf("the service is not running: %s", st.Detail)
	}
	if err != nil {
		m.log.Error("uppdatering misslyckades", "värd", h.Name, "arbetslast", name, "fel", err)
	}
}

// installProgram skickar programmen till värden och väntar tills
// värdagenten svarar med den nya versionen.
func (m *maintenance) installProgram(ctx context.Context, h namedHost, b programuppdatering.Bundle, want string) error {
	m.log.Info("uppdaterar programmen på värden", "värd", h.Name, "version", want)
	if _, err := h.C.InstallProgram(ctx, b.Manifest, b.Signature, b.Programs); err != nil {
		return err
	}
	end := m.now().Add(m.down + m.up)
	for m.now().Before(end) {
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err == nil && info.Version == want {
			m.log.Info("värdagenten kör den nya versionen", "värd", h.Name, "version", want)
			return nil
		}
	}
	return fmt.Errorf("the host agent did not answer with version %s", want)
}

// waitBackup väntar ut en pågående backup på värden, högst backupWait.
func (m *maintenance) waitBackup(ctx context.Context, h namedHost) error {
	deadline := m.now().Add(m.backupWait)
	for {
		bctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		b, err := h.C.Backup(bctx)
		cancel()
		if err != nil || b.State != agentapi.BackupRunning {
			return nil
		}
		if m.now().After(deadline) {
			return errors.New("the backup did not finish; the host is restarted next Sunday")
		}
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
	}
}

// rebootHost väntar ut en pågående backup, startar om värden och väntar
// tills den svarar igen.
func (m *maintenance) rebootHost(ctx context.Context, h namedHost, pkgs []string) error {
	if err := m.waitBackup(ctx, h); err != nil {
		return err
	}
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
		return errors.New("the host did not restart")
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
	return fmt.Errorf("the host did not answer within %s after the restart", m.up)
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
