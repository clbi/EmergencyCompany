//go:build unix

package netconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/role"
)

// StatePath is where a change that nobody has confirmed yet is saved. The
// conductor, the host agent and ec-network on the same machine share it.
const StatePath = "/var/lib/emergencycompany/network-pending.json"

// ErrPending means that an earlier change is not confirmed yet.
var ErrPending = errors.New("the last change of the network settings is not confirmed yet. Confirm it or go back first")

// ErrNotPending means that there is no change to confirm, probably because the
// time ran out and the old settings are back.
var ErrNotPending = errors.New("there is no change to confirm; if the time ran out the old settings are back")

// Manager changes the settings on the machine it runs on.
//
// A change is written to disk together with the old files. Until someone
// confirms it, Watch in any of our programs on the machine puts the old files
// back when the time is up, also if the program that made the change has
// stopped, or the machine has been restarted.
type Manager struct {
	Dir   string
	State string
	Host  bool // the machine runs the host agent
	Sys   string
	Log   *slog.Logger
	// Reload makes systemd-networkd use the files.
	Reload func(ctx context.Context) error
	// Clock gives the boot's ID and the time since boot. The wall clock cannot
	// be used: it may jump when the network change gives the machine NTP.
	Clock func() (boot string, up time.Duration)
}

// NewManager is the Manager for this machine, or nil if it is not installed
// (for example in a development environment).
func NewManager(rolePath string, log *slog.Logger) *Manager {
	r := role.Read(rolePath)
	if r == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(Dir, networkFile)); err != nil {
		return nil
	}
	return &Manager{Dir: Dir, State: StatePath, Host: r != "dirigent", Sys: "/sys", Log: log, Reload: reload, Clock: clock}
}

func reload(ctx context.Context) error {
	// networkd reconfigures the cards whose files changed, moves cards in and
	// out of the bridge, and removes the old addresses.
	out, err := exec.CommandContext(ctx, "networkctl", "reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("networkctl reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func clock() (string, time.Duration) {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	b, _ := os.ReadFile("/proc/uptime")
	s, _, _ := strings.Cut(string(b), " ")
	up, _ := strconv.ParseFloat(s, 64)
	return strings.TrimSpace(string(id)), time.Duration(up * float64(time.Second))
}

// pending is an unconfirmed change.
type pending struct {
	Boot     string            `json:"boot"`
	Deadline time.Duration     `json:"deadline"` // since boot
	New      Network           `json:"new"`
	Old      map[string]string `json:"old"`
}

// Current is the settings on disk.
func (m *Manager) Current() (Network, error) { return Read(m.Dir, m.Host) }

// NICs are the machine's physical network cards.
func (m *Manager) NICs() ([]NIC, error) { return ListNICs(m.Sys) }

// Check says whether n can be applied.
func (m *Manager) Check(n Network) error {
	if err := n.ValidateChange(); err != nil {
		return err
	}
	if p, err := m.load(); err != nil {
		return err
	} else if p != nil {
		return ErrPending
	}
	if n.Interface == "" {
		return nil
	}
	nics, err := m.NICs()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(nics, func(c NIC) bool { return c.Name == n.Interface }) {
		return fmt.Errorf("the machine has no network card %s", n.Interface)
	}
	return nil
}

// Apply changes the settings. The old ones come back after keep unless Confirm
// is called.
func (m *Manager) Apply(ctx context.Context, n Network, keep time.Duration) error {
	if err := m.Check(n); err != nil {
		return err
	}
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if p, err := m.load(); err != nil {
		return err
	} else if p != nil {
		return ErrPending
	}
	old := map[string]string{}
	for _, f := range allFiles {
		b, err := os.ReadFile(filepath.Join(m.Dir, f))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		old[f] = string(b)
	}
	boot, up := m.Clock()
	b, err := json.MarshalIndent(pending{Boot: boot, Deadline: up + keep, New: n, Old: old}, "", "  ")
	if err != nil {
		return err
	}
	// The way back is on disk before anything changes.
	if err := writeFile(m.State, b, 0o600); err != nil {
		return err
	}
	m.log().Warn("changing the network settings", "network", n.String(), "confirm_within", keep.String())
	err = m.write(n.Files(m.Host))
	if err == nil {
		err = m.Reload(ctx)
	}
	if err != nil {
		return errors.Join(err, m.revertLocked(context.WithoutCancel(ctx), old))
	}
	return nil
}

// Confirm keeps the new settings.
func (m *Manager) Confirm() error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	p, err := m.load()
	if err != nil {
		return err
	}
	if p == nil || m.left(p) <= 0 {
		return ErrNotPending
	}
	if err := os.Remove(m.State); err != nil {
		return err
	}
	m.log().Info("the network settings are confirmed", "network", p.New.String())
	return nil
}

// Revert puts the old settings back now.
func (m *Manager) Revert(ctx context.Context) error { return m.revert(ctx, false) }

func (m *Manager) revert(ctx context.Context, onlyExpired bool) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	p, err := m.load()
	if err != nil {
		return err
	}
	if p == nil {
		return ErrNotPending
	}
	if onlyExpired && m.left(p) > 0 {
		return nil
	}
	m.log().Warn("the network settings are not confirmed, putting the old ones back", "network", p.New.String())
	return m.revertLocked(ctx, p.Old)
}

func (m *Manager) revertLocked(ctx context.Context, old map[string]string) error {
	if err := m.write(old); err != nil {
		return err
	}
	if err := m.Reload(ctx); err != nil {
		return err
	}
	return os.Remove(m.State)
}

// Pending gives the unconfirmed change, if any.
func (m *Manager) Pending() *Pending {
	p, err := m.load()
	if err != nil || p == nil {
		return nil
	}
	return &Pending{New: p.New, Left: max(0, int(m.left(p)/time.Second))}
}

// Watch puts the old settings back when the time for a change is up.
func (m *Manager) Watch(ctx context.Context) {
	for {
		if p, err := m.load(); err == nil && p != nil && m.left(p) <= 0 {
			if err := m.revert(ctx, true); err != nil && !errors.Is(err, ErrNotPending) {
				m.log().Error("the old network settings could not be put back", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// left is the time left to confirm. A restart counts as time up.
func (m *Manager) left(p *pending) time.Duration {
	boot, up := m.Clock()
	if boot != p.Boot {
		return 0
	}
	return p.Deadline - up
}

func (m *Manager) load() (*pending, error) {
	b, err := os.ReadFile(m.State)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p pending
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", m.State, err)
	}
	return &p, nil
}

// write makes files the only settings files in Dir.
func (m *Manager) write(files map[string]string) error {
	for _, f := range allFiles {
		p := filepath.Join(m.Dir, f)
		if c, ok := files[f]; ok {
			if err := writeFile(p, []byte(c), 0o644); err != nil {
				return err
			}
		} else if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// writeFile replaces path in one step, so that a power cut leaves the old or
// the new file and never half of one.
func writeFile(path string, b []byte, mode fs.FileMode) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// lock lets one program at a time change the settings.
func (m *Manager) lock() (func(), error) {
	f, err := os.OpenFile(m.State+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (m *Manager) log() *slog.Logger {
	if m.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return m.Log
}
