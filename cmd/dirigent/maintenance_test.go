package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
)

// rebootHostFake is a host that restarts: after Reboot it does not answer
// for downPolls queries and then no longer waits for a restart.
type rebootHostFake struct {
	mu        sync.Mutex
	name      string
	required  bool
	backup    []string // the backup's state for each query, the last one then holds
	downPolls int
	never     bool // never comes back
	rebooted  bool
	order     *[]string
}

func (f *rebootHostFake) Info(context.Context) (agentapi.HostInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rebooted && (f.never || f.downPolls > 0) {
		f.downPolls--
		return agentapi.HostInfo{}, errors.New("does not answer")
	}
	return agentapi.HostInfo{Hostname: f.name, Updates: &agentapi.UpdateStatus{Apt: true, RebootRequired: f.required && !f.rebooted,
		RebootPackages: []string{"libc6"}}}, nil
}

func (f *rebootHostFake) Restart(context.Context, string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{}, errors.New("should not be restarted")
}

func (f *rebootHostFake) Get(context.Context, string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{}, errors.New("does not exist")
}

func (f *rebootHostFake) InstallProgram(context.Context, []byte, []byte, string) (agentapi.ProgramResult, error) {
	return agentapi.ProgramResult{}, errors.New("should not be updated")
}

func (f *rebootHostFake) InstallKernel(context.Context, []byte, []byte, string) (agentapi.KernelResult, error) {
	return agentapi.KernelResult{}, errors.New("should not get the kernel")
}

func (f *rebootHostFake) Backup(context.Context) (agentapi.BackupStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.backup) == 0 {
		return agentapi.BackupStatus{}, nil
	}
	s := f.backup[0]
	if len(f.backup) > 1 {
		f.backup = f.backup[1:]
	}
	return agentapi.BackupStatus{State: s}, nil
}

func (f *rebootHostFake) Reboot(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.backup != nil && f.backup[0] == agentapi.BackupRunning {
		return errors.New("restart during backup")
	}
	f.rebooted = true
	*f.order = append(*f.order, f.name)
	return nil
}

func testMaintenance(hosts []namedHost, local agentapi.UpdateStatus, order *[]string) (*maintenance, *bytes.Buffer) {
	var buf bytes.Buffer
	m := &maintenance{
		log:   slog.New(slog.NewTextHandler(&buf, nil)),
		hosts: func() []namedHost { return hosts },
		local: func() agentapi.UpdateStatus { return local },
		rebootSelf: func(context.Context) error {
			*order = append(*order, "dirigent")
			return nil
		},
		now:  time.Now,
		poll: time.Millisecond, down: time.Second, up: time.Second, backupWait: time.Second,
	}
	return m, &buf
}

func TestMaintenanceOrder(t *testing.T) {
	var order []string
	router := &rebootHostFake{name: "router", required: true, downPolls: 2, order: &order}
	v2 := &rebootHostFake{name: "vard2", required: true, downPolls: 3, backup: []string{agentapi.BackupRunning, agentapi.BackupRunning, "done"}, order: &order}
	v3 := &rebootHostFake{name: "vard3", required: false, order: &order}
	m, buf := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}, {"vard3", false, v3}},
		agentapi.UpdateStatus{Apt: true, RebootRequired: true}, &order)
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, buf)
	}
	if got := strings.Join(order, ","); got != "vard2,router,dirigent" {
		t.Fatalf("ordning %s, vill ha vard2,router,dirigent", got)
	}
}

func TestMaintenanceStopsWhenHostDoesNotReturn(t *testing.T) {
	var order []string
	router := &rebootHostFake{name: "router", required: true, order: &order}
	v2 := &rebootHostFake{name: "vard2", required: true, never: true, order: &order}
	m, buf := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}}, agentapi.UpdateStatus{Apt: true, RebootRequired: true}, &order)
	if err := m.RunOnce(context.Background()); err == nil {
		t.Fatal("the maintenance should be aborted")
	}
	if got := strings.Join(order, ","); got != "vard2" {
		t.Fatalf("order %s: the router and the conductor should not be restarted", got)
	}
	if !strings.Contains(buf.String(), `msg="restart failed" host=vard2`) {
		t.Fatalf("the log lacks the line socd alerts on:\n%s", buf)
	}
}

func TestMaintenanceWaitsForBackup(t *testing.T) {
	var order []string
	v := &rebootHostFake{name: "vard2", required: true, backup: []string{agentapi.BackupRunning}, order: &order}
	m, _ := testMaintenance([]namedHost{{"vard2", false, v}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.backupWait = 20 * time.Millisecond
	if err := m.RunOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("error %v, want the backup to hold back the restart", err)
	}
	if len(order) != 0 {
		t.Fatalf("restarted during backup: %v", order)
	}
}

func TestCheckStale(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var order []string
	old := &staleHost{s: agentapi.UpdateStatus{Apt: true, LastUpgrade: now.Add(-5 * 24 * time.Hour)}}
	fresh := &staleHost{s: agentapi.UpdateStatus{Apt: true, LastUpgrade: now.Add(-time.Hour)}}
	m, buf := testMaintenance([]namedHost{{"router", true, fresh}, {"vard2", false, old}}, agentapi.UpdateStatus{}, &order)
	m.now = func() time.Time { return now }
	m.CheckStale(context.Background())
	m.CheckStale(context.Background())
	if n := strings.Count(buf.String(), `msg="no security update"`); n != 1 {
		t.Fatalf("%d alerts, want 1 (vard2, once a day):\n%s", n, buf)
	}
	if !strings.Contains(buf.String(), "host=vard2") {
		t.Fatalf("the alert concerns the wrong host:\n%s", buf)
	}
	now = now.Add(25 * time.Hour)
	m.CheckStale(context.Background())
	if n := strings.Count(buf.String(), `msg="no security update"`); n != 2 {
		t.Fatalf("%d alerts after a day, want 2", n)
	}
}

type staleHost struct {
	s         agentapi.UpdateStatus
	restarted []string
	version   string
	// broken: the new version does not start.
	broken    bool
	installed []string
	// silent is how many calls are not answered while the host agent restarts.
	silent int
}

func (h *staleHost) Info(context.Context) (agentapi.HostInfo, error) {
	if len(h.installed) > 0 && h.silent > 0 {
		h.silent--
		return agentapi.HostInfo{}, errors.New("connection refused")
	}
	return agentapi.HostInfo{Version: h.version, Updates: &h.s}, nil
}

func (h *staleHost) InstallProgram(_ context.Context, _, _ []byte, _ string) (agentapi.ProgramResult, error) {
	h.installed = append(h.installed, "v2026.12.21")
	if !h.broken {
		h.version = "v2026.12.21"
		// The new ec-svc makes the services wait for a restart.
		h.s.PendingWorkloads = []string{"dns", "dhcp"}
	}
	return agentapi.ProgramResult{Version: "v2026.12.21"}, nil
}

func TestMaintenanceInstallsPrograms(t *testing.T) {
	var order []string
	router := &staleHost{version: "v2026.12.14", s: agentapi.UpdateStatus{Apt: true}}
	v2 := &staleHost{version: "v2026.12.14", s: agentapi.UpdateStatus{Apt: true}}
	uptodate := &staleHost{version: "v2026.12.21", s: agentapi.UpdateStatus{Apt: true}}
	m, buf := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}, {"vard3", false, uptodate}}, agentapi.UpdateStatus{Apt: true}, &order)
	rel := &release.Manifest{Version: "v2026.12.21"}
	m.program = func() (programupdate.Bundle, *release.Manifest, bool) {
		return programupdate.Bundle{}, rel, true
	}
	var self []string
	m.installSelf = func(context.Context, programupdate.Bundle) error { self = append(self, "installed"); return nil }
	m.restartSelf = func() { self = append(self, "restarted") }
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, buf)
	}
	if len(router.installed) != 1 || len(v2.installed) != 1 || len(uptodate.installed) != 0 {
		t.Fatalf("installerat: router %v, vard2 %v, vard3 %v", router.installed, v2.installed, uptodate.installed)
	}
	if got := strings.Join(router.restarted, ","); got != "dns,dhcp" {
		t.Fatalf("the services were not restarted with the new ec-svc: %s", got)
	}
	if strings.Join(self, ",") != "installed,restarted" {
		t.Fatalf("conductor: %v", self)
	}

	// A host that does not come up with the new version stops the rest.
	router = &staleHost{version: "v2026.12.14", s: agentapi.UpdateStatus{Apt: true}}
	v2 = &staleHost{version: "v2026.12.14", broken: true, s: agentapi.UpdateStatus{Apt: true}}
	self = nil
	m, buf = testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.program = func() (programupdate.Bundle, *release.Manifest, bool) {
		return programupdate.Bundle{}, rel, true
	}
	m.installSelf = func(context.Context, programupdate.Bundle) error { self = append(self, "installed"); return nil }
	m.down, m.up = 10*time.Millisecond, 10*time.Millisecond
	if err := m.RunOnce(context.Background()); err == nil {
		t.Fatal("the maintenance should be aborted")
	}
	if len(router.installed) != 0 || len(self) != 0 {
		t.Fatalf("the router %v or the conductor %v was updated despite the error", router.installed, self)
	}
	if !strings.Contains(buf.String(), `msg="update failed" host=vard2 workload=vardagent`) {
		t.Fatalf("the alert is missing:\n%s", buf)
	}

	// A host agent that comes back with the previous version is not waited for.
	v2 = &staleHost{version: "v2026.12.14", broken: true, silent: 2, s: agentapi.UpdateStatus{Apt: true}}
	m, _ = testMaintenance([]namedHost{{"router", true, v2}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.program = func() (programupdate.Bundle, *release.Manifest, bool) {
		return programupdate.Bundle{}, rel, true
	}
	m.down, m.up = time.Hour, time.Hour
	if err := m.RunOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "went back to v2026.12.14") {
		t.Fatalf("the rollback was not noticed: %v", err)
	}
}
func (h *staleHost) InstallKernel(context.Context, []byte, []byte, string) (agentapi.KernelResult, error) {
	return agentapi.KernelResult{}, errors.New("should not get the kernel")
}

func (h *staleHost) Backup(context.Context) (agentapi.BackupStatus, error) {
	return agentapi.BackupStatus{}, nil
}
func (h *staleHost) Reboot(context.Context) error { return errors.New("should not be restarted") }
func (h *staleHost) Restart(_ context.Context, name string) (agentapi.WorkloadStatus, error) {
	h.restarted = append(h.restarted, name)
	if name == "trasig" {
		return agentapi.WorkloadStatus{Name: name, State: agentapi.Stopped, Detail: "exited"}, nil
	}
	return agentapi.WorkloadStatus{Name: name, State: agentapi.Running}, nil
}
func (h *staleHost) Get(_ context.Context, name string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{Name: name, State: agentapi.Stopped, Detail: "exited"}, nil
}

func TestMaintenanceRestartsWorkloads(t *testing.T) {
	var order []string
	h := &staleHost{s: agentapi.UpdateStatus{Apt: true, PendingWorkloads: []string{"chatt-db", "trasig", "dns"}}}
	m, buf := testMaintenance([]namedHost{{"router", true, h}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.up = 20 * time.Millisecond
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.restarted, ","); got != "chatt-db,trasig,dns" {
		t.Fatalf("restarted %s", got)
	}
	if n := strings.Count(buf.String(), `msg="update failed"`); n != 1 || !strings.Contains(buf.String(), "workload=trasig") {
		t.Fatalf("the alert for the service that does not start:\n%s", buf)
	}
}

func TestNextMaintenance(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	for _, c := range []struct{ now, want string }{
		{"2026-12-20 04:59", "2026-12-20 05:00"}, // Sunday before the window
		{"2026-12-20 05:00", "2026-12-27 05:00"},
		{"2026-12-16 12:00", "2026-12-20 05:00"}, // onsdag
	} {
		now, _ := time.ParseInLocation("2006-01-02 15:04", c.now, loc)
		if got := defaultRestarts.next(now).Format("2006-01-02 15:04"); got != c.want {
			t.Errorf("%s: %s, vill ha %s", c.now, got, c.want)
		}
	}
}

// kernelHost is a host that gets a new kernel and restarts with it, or
// with the previous one if bad is set (systemd-boot falls back).
type kernelHost struct {
	mu        sync.Mutex
	name      string
	version   string
	s         agentapi.UpdateStatus
	bad       bool
	down      int
	installed int
	order     *[]string
}

func (h *kernelHost) Info(context.Context) (agentapi.HostInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down > 0 {
		h.down--
		return agentapi.HostInfo{}, errors.New("does not answer")
	}
	s := h.s
	return agentapi.HostInfo{Hostname: h.name, Version: h.version, Updates: &s}, nil
}

func (h *kernelHost) InstallProgram(context.Context, []byte, []byte, string) (agentapi.ProgramResult, error) {
	return agentapi.ProgramResult{}, errors.New("should not get the programs")
}

func (h *kernelHost) InstallKernel(_ context.Context, _, _ []byte, kernel string) (agentapi.KernelResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	kver, err := programupdate.KernelVersion(kernel)
	if err != nil {
		return agentapi.KernelResult{}, err
	}
	h.installed++
	h.s.KernelInstalled = kver
	h.s.RebootRequired = true
	h.s.RebootPackages = []string{"linux-ec-" + kver}
	*h.order = append(*h.order, h.name+" kernel")
	return agentapi.KernelResult{Kernel: kver}, nil
}

func (h *kernelHost) Reboot(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = 2
	h.s.RebootRequired = false
	h.s.RebootPackages = nil
	if !h.bad {
		h.s.Kernel = h.s.KernelInstalled
	}
	*h.order = append(*h.order, h.name+" reboot")
	return nil
}

func (h *kernelHost) Backup(context.Context) (agentapi.BackupStatus, error) {
	return agentapi.BackupStatus{}, nil
}
func (h *kernelHost) Restart(context.Context, string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{}, errors.New("should not be restarted")
}
func (h *kernelHost) Get(context.Context, string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{}, errors.New("does not exist")
}

// kernelArtifact writes a KernelArtifact with the kernel kver.
func kernelArtifact(t *testing.T, kver string) string {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for name, body := range map[string]string{programupdate.KernelVersionFile: kver + "\n", "uki.efi": "MZ"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	var zb bytes.Buffer
	zw, _ := zstd.NewWriter(&zb)
	_, _ = zw.Write(tb.Bytes())
	_ = zw.Close()
	p := filepath.Join(t.TempDir(), programupdate.KernelArtifact)
	if err := os.WriteFile(p, zb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMaintenanceInstallsKernel(t *testing.T) {
	const old, kver = "6.8.0-90-generic", "6.8.0-94-generic"
	kernel := kernelArtifact(t, kver)
	rel := &release.Manifest{Version: "v2026.12.21"}
	setup := func(bad bool) (*maintenance, *bytes.Buffer, *[]string, *kernelHost, *kernelHost, *kernelHost, *[]string) {
		var order, self []string
		host := func(name string) *kernelHost {
			return &kernelHost{name: name, version: rel.Version, order: &order, s: agentapi.UpdateStatus{Apt: true, Kernel: old}}
		}
		router, v2, done := host("router"), host("vard2"), host("vard3")
		v2.bad = bad
		done.s.Kernel, done.s.KernelInstalled = kver, kver
		m, buf := testMaintenance([]namedHost{{"router", true, router}, {"vard2", false, v2}, {"vard3", false, done}}, agentapi.UpdateStatus{Apt: true, Kernel: old}, &order)
		m.program = func() (programupdate.Bundle, *release.Manifest, bool) {
			return programupdate.Bundle{Kernel: kernel}, rel, true
		}
		local := agentapi.UpdateStatus{Apt: true, Kernel: old}
		m.local = func() agentapi.UpdateStatus { return local }
		m.installSelf = func(context.Context, programupdate.Bundle) error { return programupdate.ErrNotNewer }
		m.installSelfKernel = func(_ context.Context, b programupdate.Bundle) (string, error) {
			self = append(self, "kernel")
			local.KernelInstalled, local.RebootRequired = kver, true
			return kver, nil
		}
		m.restartSelf = func() { self = append(self, "restarted") }
		return m, buf, &order, router, v2, done, &self
	}

	m, buf, order, router, _, done, self := setup(false)
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, buf)
	}
	want := "vard2 kernel,vard2 reboot,router kernel,router reboot,dirigent"
	if got := strings.Join(*order, ","); got != want {
		t.Fatalf("ordning %s, vill ha %s\n%s", got, want, buf)
	}
	if done.installed != 0 || router.s.Kernel != kver {
		t.Fatalf("vard3 got the kernel %d times, the router runs %s", done.installed, router.s.Kernel)
	}
	if strings.Join(*self, ",") != "kernel" {
		t.Fatalf("conductor: %v (should reboot, not just restart the program)", *self)
	}

	// A kernel that does not start stops the maintenance and alerts.
	m, buf, order, router, _, _, self = setup(true)
	if err := m.RunOnce(context.Background()); err == nil {
		t.Fatalf("the maintenance should be aborted\n%s", buf)
	}
	if router.installed != 0 || len(*self) != 0 {
		t.Fatalf("the router (%d) or the conductor (%v) got the kernel despite the error", router.installed, *self)
	}
	if !strings.Contains(buf.String(), `msg="update failed" host=vard2 workload=kernel`) {
		t.Fatalf("the alert is missing:\n%s", buf)
	}
	// The broken kernel is not installed again, but is alerted once a day.
	buf.Reset()
	*order = nil
	m.CheckStale(context.Background())
	m.CheckStale(context.Background())
	if n := strings.Count(buf.String(), `workload=kernel`); n != 1 {
		t.Fatalf("%d alerts about the kernel, want 1:\n%s", n, buf)
	}
}
