package main

// The maintenance window (ADR 0021): the security updates are installed every
// night by unattended-upgrades on the conductor and the hosts. If an update
// requires a restart, the conductor does it in the maintenance window, on
// Sundays at 05.00 or when the administrator chose (ADR 0051), one machine at a time: the other hosts first, the router host last among the hosts and
// the conductor very last. No host is restarted while it takes a backup.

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
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/version"
)

// Times for the maintenance.
const (
	// updatesStaleAfter is how long a machine may go without security updates
	// before the conductor raises an alert.
	updatesStaleAfter = 72 * time.Hour
)

// maintHost is what the maintenance needs from a host (agentapi.Client).
type maintHost interface {
	Info(context.Context) (agentapi.HostInfo, error)
	Backup(context.Context) (agentapi.BackupStatus, error)
	Reboot(context.Context) error
	Restart(context.Context, string) (agentapi.WorkloadStatus, error)
	Get(context.Context, string) (agentapi.WorkloadStatus, error)
	InstallProgram(ctx context.Context, manifest, signature []byte, programs string) (agentapi.ProgramResult, error)
	InstallKernel(ctx context.Context, manifest, signature []byte, kernel string) (agentapi.KernelResult, error)
}

// namedHost is a paired host. Router is the first paired host.
type namedHost struct {
	Name   string
	Router bool
	C      maintHost
}

// maintenance is the maintenance window.
type maintenance struct {
	log *slog.Logger
	// hosts gives the paired hosts in pairing order.
	hosts func() []namedHost
	// local gives the conductor's own state, and rebootSelf restarts it.
	local      func() agentapi.UpdateStatus
	rebootSelf func(context.Context) error
	now        func() time.Time
	// program gives the downloaded release, if there is a newer one (ADR 0021).
	// installSelf installs it on the conductor and restartSelf restarts the
	// conductor with the new programs. Nil means the programs are not
	// updated.
	program     func() (programupdate.Bundle, *release.Manifest, bool)
	installSelf func(context.Context, programupdate.Bundle) error
	restartSelf func()
	// installSelfKernel puts the kernel in the release in place on the conductor
	// (issue #146); the conductor then restarts. Nil means the kernel is not
	// updated on the conductor.
	installSelfKernel func(context.Context, programupdate.Bundle) (string, error)
	// localHost is the host that runs on the same machine as the conductor
	// (ADR 0023), or empty. It is restarted together with the conductor, last.
	localHost string
	// poll is how often a host is asked during the restart, and down/up how long
	// it may take to go down and come up; backupWait how long an ongoing backup
	// may hold back the restart.
	poll, down, up, backupWait time.Duration

	// use is held during the maintenance, so that a new release is not
	// downloaded over the one being installed. Nil in tests.
	use *sync.Mutex
	// install says whether new versions are to be installed in the maintenance
	// window (ADR 0033). Nil means yes. Without it only the restarts that the
	// security updates require are done.
	install func() bool
	// next is the first maintenance window after a time (ADR 0051), and
	// rescheduled wakes Run when it has changed. Nil means the default.
	next        func(time.Time) time.Time
	rescheduled chan struct{}
	// busy gives an error while something runs that a restart would break: a
	// backup or a step in the plan. The window waits for it, at most backupWait.
	// Nil means never.
	busy func(context.Context) error
	// steps are what the ongoing run does. Only the run touches them.
	steps updateSteps
	// progress is told what happens, for the Updates page: the steps when they
	// change, and in problem something that went wrong outside them without
	// stopping the maintenance. Nil means nobody listens.
	progress func(steps updateSteps, problem string)
	// began and ended are called around each run in the maintenance window.
	began func(install bool)
	ended func(error)

	mu sync.Mutex
	// warned is when the conductor last raised an alert about a machine without
	// security updates, so that it happens at most once a day.
	warned map[string]time.Time
}

func newMaintenance(env *Env, log *slog.Logger) *maintenance {
	localHost := ""
	if env.SameMachine != nil {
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
					log.Warn("maintenance: cannot reach the host", "host", h.Name, "error", err)
					continue
				}
				out = append(out, namedHost{Name: h.Name, Router: i == 0, C: c})
			}
			return out
		},
		local:   env.LocalUpdates,
		program: env.Programs.Staged,
		installSelf: func(ctx context.Context, b programupdate.Bundle) error {
			_, err := (&programupdate.Installer{Current: version.Version, TempDir: filepath.Join(env.StateDir, "program")}).Install(ctx, b)
			return err
		},
		installSelfKernel: func(ctx context.Context, b programupdate.Bundle) (string, error) {
			return (&programupdate.Installer{Current: version.Version, TempDir: filepath.Join(env.StateDir, "program")}).InstallKernel(ctx, b.Manifest, b.Signature, b.Kernel)
		},
		restartSelf: env.Restart,
		rebootSelf:  osupdate.Reboot,
		now:         time.Now,
		poll:        10 * time.Second, down: 3 * time.Minute, up: 15 * time.Minute, backupWait: 2 * time.Hour,
	}
}

// Run waits for each maintenance window and checks every hour that
// the machines get their security updates.
func (m *maintenance) Run(ctx context.Context) {
	check := time.NewTicker(time.Hour)
	defer check.Stop()
	for {
		next := defaultRestarts.next
		if m.next != nil {
			next = m.next
		}
		t := time.NewTimer(time.Until(next(m.now())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.rescheduled:
			t.Stop()
		case <-check.C:
			t.Stop()
			m.CheckStale(ctx)
		case <-t.C:
			m.window(ctx)
		}
	}
}

// window is the maintenance at the chosen time.
func (m *maintenance) window(ctx context.Context) {
	if m.use != nil {
		m.use.Lock()
		defer m.use.Unlock()
	}
	if err := m.waitIdle(ctx); err != nil {
		m.log.Error("the maintenance was stopped", "error", err)
		// Nothing was installed, so an approval still holds.
		if m.began != nil {
			m.began(false)
		}
		if m.ended != nil {
			m.ended(err)
		}
		return
	}
	install := m.install == nil || m.install()
	if m.began != nil {
		m.began(install)
	}
	err := m.run(ctx, install)
	if err != nil {
		m.log.Error("the maintenance was stopped", "error", err)
	}
	if m.ended != nil {
		m.ended(err)
	}
}

// waitIdle waits until nothing runs that a restart would break. The window can
// be at the same time as the night's backup.
func (m *maintenance) waitIdle(ctx context.Context) error {
	if m.busy == nil {
		return nil
	}
	end := m.now().Add(m.backupWait)
	for {
		err := m.busy(ctx)
		if err == nil {
			return nil
		}
		if m.now().After(end) {
			return fmt.Errorf("nothing was restarted, the next try is in the next maintenance window: %w", err)
		}
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
	}
}

func (m *maintenance) report(problem string) {
	if m.progress != nil {
		m.progress(m.steps, problem)
	}
}

func (m *maintenance) problem(format string, args ...any) { m.report(fmt.Sprintf(format, args...)) }

// replan says what is left to do on a host, or on the conductor if it is empty.
func (m *maintenance) replan(host string, texts []string) {
	m.steps.replan(host, texts)
	m.report("")
}

func (m *maintenance) begin(host, text string) {
	m.steps.begin(host, text, m.now())
	m.report("")
}

// note says what the running step waits for.
func (m *maintenance) note(text string) {
	if r := m.steps.running(); r != nil && r.Note != text {
		r.Note = text
		m.report("")
	}
}

func (m *maintenance) finish(err error) {
	m.steps.finish(err, m.now())
	m.report("")
}

// What is done on a machine.
func installStep(version string) string { return "Install " + version }
func kernelStep(kver string) string     { return "Install the kernel " + kver }
func workloadStep(name string) string   { return "Restart " + name }

const (
	rebootStep = "Restart the machine"
	// ownServicesStep stands for the services that run on our programs, until
	// the host has the programs and says which they are.
	ownServicesStep = "Restart the services that use the programs"
)

// hostSteps are what is left to do on a host. want is the release's version,
// empty if no programs are installed.
func (m *maintenance) hostSteps(h namedHost, info agentapi.HostInfo, want, kver string, install bool) []string {
	var out []string
	program := want != "" && release.Newer(want, info.Version)
	if program {
		out = append(out, installStep(want))
	}
	kernel := kver != "" && needsKernel(info.Updates, kver)
	if kernel {
		out = append(out, kernelStep(kver))
	}
	if info.Updates != nil && install {
		for _, w := range info.Updates.PendingWorkloads {
			out = append(out, workloadStep(w))
		}
	}
	if program {
		out = append(out, ownServicesStep)
	}
	if h.Name != m.localHost && (kernel || info.Updates != nil && info.Updates.RebootRequired) {
		out = append(out, rebootStep)
	}
	return out
}

// conductorSteps are what is left to do on the conductor. installed means that
// the host agent on the same machine puts the programs and the kernel in place.
func (m *maintenance) conductorSteps(want, kver string, installed bool) []string {
	var out []string
	s := m.local()
	kernel := kver != "" && needsKernel(&s, kver) && (installed || m.installSelfKernel != nil)
	if want != "" && !installed {
		out = append(out, installStep(want))
		if kernel {
			out = append(out, kernelStep(kver))
		}
	}
	switch {
	case s.RebootRequired || kernel:
		out = append(out, rebootConductor)
	case want != "" && m.restartSelf != nil:
		out = append(out, restartConductor)
	}
	return out
}

// planAll asks every host what it needs, so that the whole update is shown from
// the start. A host that does not answer is asked again when its turn comes.
func (m *maintenance) planAll(ctx context.Context, hs []namedHost, want, kver string, install bool) {
	steps := make([][]string, len(hs))
	sameMachine := false
	var wg sync.WaitGroup
	for i, h := range hs {
		sameMachine = sameMachine || h.Name == m.localHost
		wg.Add(1)
		go func() {
			defer wg.Done()
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if info, err := h.C.Info(ictx); err == nil {
				steps[i] = m.hostSteps(h, info, want, kver, install)
			}
		}()
	}
	wg.Wait()
	for i, h := range hs {
		m.steps = append(m.steps, waitingSteps(h.Name, steps[i])...)
	}
	m.steps = append(m.steps, waitingSteps("", m.conductorSteps(want, kver, sameMachine))...)
	m.report("")
}

// CheckStale logs "no security update" for every machine that has not had
// security updates in three days, and "update failed" for a machine whose
// new kernel did not start, at most once a day and machine. socd raises
// alerts on the lines.
func (m *maintenance) CheckStale(ctx context.Context) {
	now := m.now()
	// once says whether key has not been alerted in the last day.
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
		if s.KernelFailed() && once(name+"/kernel") {
			m.log.Error("update failed", "host", name, "workload", "kernel",
				"error", fmt.Sprintf("the kernel %s did not start, running %s", s.KernelInstalled, s.Kernel))
		}
		if !osupdate.Stale(s, now, updatesStaleAfter) || !once(name) {
			return
		}
		last := "never"
		if !s.LastUpgrade.IsZero() {
			last = s.LastUpgrade.Local().Format("2006-01-02 15:04")
		}
		args := []any{"host", name, "last", last}
		if s.UpgradeError != "" {
			// The rule in socd takes the machine's name from the last host=.
			args = append(args, "reason", strings.ReplaceAll(s.UpgradeError, "host=", "host "))
		}
		m.log.Warn("no security update", args...)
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

// RunOnce installs new versions and restarts the machines waiting for a restart.
func (m *maintenance) RunOnce(ctx context.Context) error { return m.run(ctx, true) }

// run restarts the machines waiting for a restart, one at a time, and first
// installs new versions if install is true. A host that does not come back
// stops the maintenance, so no more hosts go down.
func (m *maintenance) run(ctx context.Context, install bool) (err error) {
	m.steps = nil
	defer func() {
		if err != nil {
			m.finish(err)
		}
	}()
	hs := m.hosts()
	// The router host last, because the other hosts and the conductor reach
	// the internet and each other through it.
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
	var bundle programupdate.Bundle
	var rel *release.Manifest
	haveProgram := false
	if m.program != nil && install {
		bundle, rel, haveProgram = m.program()
	}
	// kver is the kernel in the release, if it has one (issue #146).
	kver := ""
	if haveProgram && bundle.Kernel != "" {
		v, err := programupdate.KernelVersion(bundle.Kernel)
		if err != nil {
			m.log.Error("update failed", "host", "dirigent", "workload", "kernel", "version", rel.Version, "error", err)
			m.problem("The kernel in %s cannot be read: %v", rel.Version, err)
		}
		kver = v
	}
	// local is the host on the same machine as the conductor, and localDone
	// that it has already put the release's programs (the conductor's too)
	// in place.
	var local *namedHost
	localDone := false
	want := ""
	if haveProgram {
		want = rel.Version
	}
	m.planAll(ctx, ordered, want, kver, install)
	for _, h := range ordered {
		if h.Name == m.localHost {
			local = &h
		}
		ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err != nil {
			m.log.Warn("maintenance: the host is not responding, skipping it", "host", h.Name, "error", err)
			m.replan(h.Name, nil)
			m.problem("The host %s does not answer and was skipped.", h.Name)
			continue
		}
		m.replan(h.Name, m.hostSteps(h, info, want, kver, install))
		if haveProgram && release.Newer(rel.Version, info.Version) {
			if err := m.installProgram(ctx, h, bundle, rel.Version); err != nil {
				m.log.Error("update failed", "host", h.Name, "workload", "vardagent", "version", rel.Version, "error", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			// The services with ec-svc are now waiting for a restart.
			info.Version = want
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if ni, err := h.C.Info(ictx); err == nil {
				info = ni
			}
			cancel()
			m.replan(h.Name, m.hostSteps(h, info, want, kver, install))
		}
		if h.Name == m.localHost && haveProgram && !release.Newer(rel.Version, info.Version) {
			localDone = true
		}
		newKernel := false
		if kver != "" && needsKernel(info.Updates, kver) {
			if err := m.installKernel(ctx, h, bundle, kver); err != nil {
				m.log.Error("update failed", "host", h.Name, "workload", "kernel", "version", rel.Version, "error", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			newKernel = true
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if ni, err := h.C.Info(ictx); err == nil {
				info = ni
			}
			cancel()
			m.replan(h.Name, m.hostSteps(h, info, want, kver, install))
		}
		if info.Updates != nil && install {
			for _, w := range info.Updates.PendingWorkloads {
				m.restartWorkload(ctx, h, w)
			}
		}
		if info.Updates == nil || !info.Updates.RebootRequired {
			continue
		}
		if h.Name == m.localHost {
			m.log.Info("the host is restarted last, together with the conductor on the same machine", "host", h.Name)
			continue
		}
		if err := m.rebootHost(ctx, h, info.Updates.RebootPackages); err != nil {
			m.log.Error("restart failed", "host", h.Name, "error", err)
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		if newKernel {
			// If the new kernel did not start, systemd-boot went back to the previous
			// one (boot counting). Then no more machines are updated.
			ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
			ni, err := h.C.Info(ictx)
			cancel()
			if err == nil && ni.Updates != nil && ni.Updates.Kernel != kver {
				err := fmt.Errorf("the kernel %s did not boot, the host is running %s", kver, ni.Updates.Kernel)
				m.log.Error("update failed", "host", h.Name, "workload", "kernel", "version", rel.Version, "error", err)
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			m.log.Info("the host runs the new kernel", "host", h.Name, "kernel", kver)
		}
	}
	m.replan("", m.conductorSteps(want, kver, localDone))
	if haveProgram && localDone {
		// The host agent on the same machine has already installed the
		// programs and the kernel; the conductor only needs to restart.
		m.log.Warn("new programs installed on the conductor", "version", rel.Version, "via", m.localHost)
		if s := m.local(); !s.RebootRequired && m.restartSelf != nil {
			m.begin("", restartConductor)
			m.restartSelf()
			return nil
		}
	} else if haveProgram && m.installSelf != nil {
		m.begin("", installStep(want))
		if err := m.installSelf(ctx, bundle); err != nil && !errors.Is(err, programupdate.ErrNotNewer) {
			m.log.Error("update failed", "host", "dirigent", "workload", "dirigent", "version", rel.Version, "error", err)
			return err
		}
		m.finish(nil)
		m.log.Warn("new programs installed on the conductor", "version", rel.Version)
		if kver != "" && m.installSelfKernel != nil && needsKernel(ptr(m.local()), kver) {
			// A kernel that cannot be installed does not stop the conductor's new
			// programs; the previous kernel is used and the error raises an alert.
			m.begin("", kernelStep(kver))
			v, err := m.installSelfKernel(ctx, bundle)
			m.finish(err)
			if err != nil {
				m.log.Error("update failed", "host", "dirigent", "workload", "kernel", "version", rel.Version, "error", err)
			} else {
				m.log.Warn("new kernel installed on the conductor", "kernel", v)
			}
		}
		if s := m.local(); !s.RebootRequired && m.restartSelf != nil {
			m.begin("", restartConductor)
			m.restartSelf()
			return nil
		}
	}
	if s := m.local(); s.RebootRequired {
		m.begin("", rebootConductor)
		if local != nil {
			// The restart also takes the host on the same machine with it.
			if err := m.waitBackup(ctx, *local); err != nil {
				m.log.Error("restart failed", "host", local.Name, "error", err)
				return err
			}
		}
		m.note("")
		m.log.Warn("the conductor restarts after security updates", "packages", strings.Join(s.RebootPackages, " "))
		if err := m.rebootSelf(ctx); err != nil {
			m.log.Error("restart failed", "host", "dirigent", "error", err)
			return err
		}
	}
	return nil
}

// needsKernel says whether a machine should get the kernel kver: it runs
// another one and has not already got it. A kernel that was installed but
// did not start is not installed again; CheckStale raises an alert about it.
func needsKernel(s *agentapi.UpdateStatus, kver string) bool {
	return s != nil && s.Kernel != "" && s.Kernel != kver && s.KernelInstalled != kver
}

func ptr[T any](v T) *T { return &v }

// installKernel sends the kernel to the host, which puts it in place and then
// waits for a restart.
func (m *maintenance) installKernel(ctx context.Context, h namedHost, b programupdate.Bundle, kver string) error {
	m.begin(h.Name, kernelStep(kver))
	m.log.Info("installing a new kernel on the host", "host", h.Name, "kernel", kver)
	res, err := h.C.InstallKernel(ctx, b.Manifest, b.Signature, b.Kernel)
	if err != nil {
		return err
	}
	if res.Kernel != kver {
		return fmt.Errorf("the host installed the kernel %q, expected %s", res.Kernel, kver)
	}
	m.finish(nil)
	return nil
}

// restartWorkload recreates a service with its new image or ec-svc and waits
// until it runs. A service that does not start is logged and socd raises an
// alert; the maintenance continues with the next.
func (m *maintenance) restartWorkload(ctx context.Context, h namedHost, name string) {
	m.begin(h.Name, workloadStep(name))
	m.log.Info("restarting the service with a new version", "host", h.Name, "workload", name)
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
		m.log.Error("update failed", "host", h.Name, "workload", name, "error", err)
		err = fmt.Errorf("did not start with the new version: %w", err)
	}
	m.finish(err)
}

// installProgram sends the programs to the host and waits until the host
// agent answers with the new version.
func (m *maintenance) installProgram(ctx context.Context, h namedHost, b programupdate.Bundle, want string) error {
	m.begin(h.Name, installStep(want))
	m.note("Sending the programs to the host")
	m.log.Info("updating the programs on the host", "host", h.Name, "version", want)
	if _, err := h.C.InstallProgram(ctx, b.Manifest, b.Signature, b.Programs); err != nil {
		return err
	}
	m.note("Waiting for the host agent to start with the new version")
	end := m.now().Add(m.down + m.up)
	wentDown := false
	for m.now().Before(end) {
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err != nil {
			wentDown = true
		} else if wentDown && info.Version != want {
			// ec-forra has put the previous version back; waiting longer does not help.
			return fmt.Errorf("the host agent did not start with version %s and went back to %s", want, info.Version)
		}
		if err == nil && info.Version == want {
			m.log.Info("the host agent runs the new version", "host", h.Name, "version", want)
			m.finish(nil)
			return nil
		}
	}
	return fmt.Errorf("the host agent did not answer with version %s", want)
}

// waitBackup waits out an ongoing backup on the host, at most backupWait.
func (m *maintenance) waitBackup(ctx context.Context, h namedHost) error {
	deadline := m.now().Add(m.backupWait)
	for {
		bctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		b, err := h.C.Backup(bctx)
		cancel()
		if err != nil || b.State != agentapi.BackupRunning {
			return nil
		}
		m.note("Waiting for the backup to finish")
		if m.now().After(deadline) {
			return errors.New("the backup did not finish; the host is restarted in the next maintenance window")
		}
		if err := sleep(ctx, m.poll); err != nil {
			return err
		}
	}
}

// rebootHost waits out an ongoing backup, restarts the host and waits until
// it answers again.
func (m *maintenance) rebootHost(ctx context.Context, h namedHost, pkgs []string) error {
	m.begin(h.Name, rebootStep)
	if err := m.waitBackup(ctx, h); err != nil {
		return err
	}
	m.note("Waiting for the machine to go down")
	m.log.Warn("restarting the host after security updates", "host", h.Name, "packages", strings.Join(pkgs, " "))
	before, _ := h.C.Info(ctx)
	if err := h.C.Reboot(ctx); err != nil {
		return err
	}
	// Wait until the host has gone down, or already come up without waiting for
	// a restart any longer, and then until it answers again.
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
	m.note("Waiting for the machine to come back")
	end = m.now().Add(m.up)
	for m.now().Before(end) {
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := h.C.Info(ictx)
		cancel()
		if err == nil && (info.Updates == nil || !info.Updates.RebootRequired) {
			m.finish(nil)
			m.log.Info("the host is up after the restart", "host", h.Name, "version", info.Version, "before", before.Version)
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
