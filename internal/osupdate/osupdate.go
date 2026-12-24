// Package osupdate reads the state of the security updates on the conductor and
// hosts, and restarts the machine in the maintenance window (ADR 0021).
// unattended-upgrades installs the updates; this package only
// reads what happened.
package osupdate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Files that apt and unattended-upgrades write, relative to the root.
const (
	aptGet         = "usr/bin/apt-get"
	upgradeStamp   = "var/lib/apt/periodic/unattended-upgrades-stamp"
	refreshStamp   = "var/lib/apt/periodic/update-success-stamp"
	rebootRequired = "run/reboot-required"
	rebootPkgs     = "run/reboot-required.pkgs"
	// installed is written by the installer and not changed after that.
	installed = "etc/emergencycompany/roll"
	// kernelRunning is the running kernel, and kernelInstalled the latest
	// that installera-karna has put in place (issue #146).
	kernelRunning   = "proc/sys/kernel/osrelease"
	kernelInstalled = "var/lib/emergencycompany/karna"
)

// Read reads the state under root (/ in production).
func Read(root string) agentapi.UpdateStatus {
	p := func(rel string) string { return filepath.Join(root, rel) }
	var s agentapi.UpdateStatus
	if _, err := os.Stat(p(aptGet)); err == nil {
		s.Apt = true
	}
	if fi, err := os.Stat(p(upgradeStamp)); err == nil {
		s.LastUpgrade = fi.ModTime().UTC()
	}
	if fi, err := os.Stat(p(refreshStamp)); err == nil {
		s.LastRefresh = fi.ModTime().UTC()
	}
	if fi, err := os.Stat(p(installed)); err == nil {
		s.Installed = fi.ModTime().UTC()
	}
	if b, err := os.ReadFile(p(kernelRunning)); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(p(kernelInstalled)); err == nil {
		s.KernelInstalled = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat(p(rebootRequired)); err == nil {
		s.RebootRequired = true
		b, _ := os.ReadFile(p(rebootPkgs))
		seen := map[string]bool{}
		for _, l := range strings.Fields(string(b)) {
			if !seen[l] {
				seen[l] = true
				s.RebootPackages = append(s.RebootPackages, l)
			}
		}
	}
	return s
}

// Stale says whether the machine should have installed security updates but
// has not done so within max (ADR 0021: three days). A machine without apt is
// not too old here; it is shown separately. A machine that has not had its first
// updates yet counts from when it was installed.
func Stale(s agentapi.UpdateStatus, now time.Time, max time.Duration) bool {
	if !s.Apt {
		return false
	}
	last := s.LastUpgrade
	if last.IsZero() {
		last = s.Installed
	}
	return last.IsZero() || now.Sub(last) > max
}

// Reboot restarts the machine in a little while, so that whoever asked for the
// restart gets an answer.
func Reboot(ctx context.Context) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return err
	}
	go func() {
		time.Sleep(2 * time.Second)
		_ = exec.CommandContext(context.WithoutCancel(ctx), "systemctl", "reboot").Run()
	}()
	return nil
}
