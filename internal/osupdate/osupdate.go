// Package osupdate läser säkerhetsuppdateringarnas läge på dirigent och
// värdar, och startar om maskinen i underhållsfönstret (ADR 0021).
// unattended-upgrades installerar uppdateringarna; det här paketet bara
// läser vad som hänt.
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

// Filer som apt och unattended-upgrades skriver, relativt roten.
const (
	aptGet         = "usr/bin/apt-get"
	upgradeStamp   = "var/lib/apt/periodic/unattended-upgrades-stamp"
	refreshStamp   = "var/lib/apt/periodic/update-success-stamp"
	rebootRequired = "run/reboot-required"
	rebootPkgs     = "run/reboot-required.pkgs"
	// kernelRunning är kärnan som körs, och kernelInstalled den senaste
	// som installera-karna har lagt på plats (issue #146).
	kernelRunning   = "proc/sys/kernel/osrelease"
	kernelInstalled = "var/lib/emergencycompany/karna"
)

// Read läser läget under root (/ i drift).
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

// Stale säger om maskinen borde ha installerat säkerhetsuppdateringar men
// inte har gjort det på max (ADR 0021: tre dygn). En maskin utan apt är
// inte för gammal här; den visas för sig.
func Stale(s agentapi.UpdateStatus, now time.Time, max time.Duration) bool {
	if !s.Apt {
		return false
	}
	return s.LastUpgrade.IsZero() || now.Sub(s.LastUpgrade) > max
}

// Reboot startar om maskinen om en liten stund, så att den som bad om
// omstarten hinner få svar.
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
