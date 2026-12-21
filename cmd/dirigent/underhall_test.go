package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// rebootHostFake är en värd som startar om: efter Reboot svarar den inte
// för downPolls frågor och väntar sedan inte längre på omstart.
type rebootHostFake struct {
	mu        sync.Mutex
	name      string
	required  bool
	backup    []string // backupens läge för varje fråga, sist gäller sedan
	downPolls int
	never     bool // kommer aldrig tillbaka
	rebooted  bool
	order     *[]string
}

func (f *rebootHostFake) Info(context.Context) (agentapi.HostInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rebooted && (f.never || f.downPolls > 0) {
		f.downPolls--
		return agentapi.HostInfo{}, errors.New("svarar inte")
	}
	return agentapi.HostInfo{Hostname: f.name, Updates: &agentapi.UpdateStatus{Apt: true, RebootRequired: f.required && !f.rebooted,
		RebootPackages: []string{"libc6"}}}, nil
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
		return errors.New("omstart under backup")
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
		t.Fatal("underhållet skulle avbrytas")
	}
	if got := strings.Join(order, ","); got != "vard2" {
		t.Fatalf("ordning %s: routern och dirigenten ska inte startas om", got)
	}
	if !strings.Contains(buf.String(), `msg="omstart misslyckades" värd=vard2`) {
		t.Fatalf("loggen saknar raden som socd larmar på:\n%s", buf)
	}
}

func TestMaintenanceWaitsForBackup(t *testing.T) {
	var order []string
	v := &rebootHostFake{name: "vard2", required: true, backup: []string{agentapi.BackupRunning}, order: &order}
	m, _ := testMaintenance([]namedHost{{"vard2", false, v}}, agentapi.UpdateStatus{Apt: true}, &order)
	m.backupWait = 20 * time.Millisecond
	if err := m.RunOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "backupen") {
		t.Fatalf("fel %v, vill ha att backupen håller tillbaka omstarten", err)
	}
	if len(order) != 0 {
		t.Fatalf("startade om under backup: %v", order)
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
	if n := strings.Count(buf.String(), `msg="ingen säkerhetsuppdatering"`); n != 1 {
		t.Fatalf("%d larm, vill ha 1 (vard2, en gång per dygn):\n%s", n, buf)
	}
	if !strings.Contains(buf.String(), "värd=vard2") {
		t.Fatalf("larmet gäller fel värd:\n%s", buf)
	}
	now = now.Add(25 * time.Hour)
	m.CheckStale(context.Background())
	if n := strings.Count(buf.String(), `msg="ingen säkerhetsuppdatering"`); n != 2 {
		t.Fatalf("%d larm efter ett dygn, vill ha 2", n)
	}
}

type staleHost struct{ s agentapi.UpdateStatus }

func (h *staleHost) Info(context.Context) (agentapi.HostInfo, error) {
	return agentapi.HostInfo{Updates: &h.s}, nil
}
func (h *staleHost) Backup(context.Context) (agentapi.BackupStatus, error) {
	return agentapi.BackupStatus{}, nil
}
func (h *staleHost) Reboot(context.Context) error { return errors.New("ska inte startas om") }

func TestNextMaintenance(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	for _, c := range []struct{ now, want string }{
		{"2026-12-20 04:59", "2026-12-20 05:00"}, // söndag före fönstret
		{"2026-12-20 05:00", "2026-12-27 05:00"},
		{"2026-12-16 12:00", "2026-12-20 05:00"}, // onsdag
	} {
		now, _ := time.ParseInLocation("2006-01-02 15:04", c.now, loc)
		if got := nextMaintenance(now).Format("2006-01-02 15:04"); got != c.want {
			t.Errorf("%s: %s, vill ha %s", c.now, got, c.want)
		}
	}
}
