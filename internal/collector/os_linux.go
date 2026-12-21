//go:build linux

package collector

import (
	"os"
	"os/exec"
	"slices"
	"strings"
)

const unit = "/etc/systemd/system/ec-collect"

// DefaultDir is where the collection keeps its files.
func DefaultDir() string { return "/var/lib/ec-collector" }

// sticks gives the mounted sticks, and mounts those that are plugged in but
// not mounted, as on a server without a desktop. release unmounts them again.
func sticks() ([]string, func()) {
	var out, mounted []string
	release := func() {
		for _, d := range mounted {
			_ = command("umount", d)
			_ = os.Remove(d)
		}
	}
	list, err := exec.Command("lsblk", "-nrpo", "PATH,HOTPLUG,FSTYPE,MOUNTPOINT").Output()
	if err != nil {
		return nil, release
	}
	for _, line := range strings.Split(string(list), "\n") {
		f := strings.Split(line, " ")
		if len(f) < 4 || f[1] != "1" || !slices.Contains([]string{"vfat", "exfat", "ext4"}, f[2]) {
			continue
		}
		if f[3] != "" {
			if d := strings.ReplaceAll(f[3], `\x20`, " "); isStick(d) {
				out = append(out, d)
			}
			continue
		}
		dir, err := os.MkdirTemp("", "ec-usb-*")
		if err != nil {
			continue
		}
		if command("mount", "-o", "nosuid,nodev,noexec", f[0], dir) != nil {
			_ = os.Remove(dir)
			continue
		}
		mounted = append(mounted, dir)
		if isStick(dir) {
			out = append(out, dir)
		}
	}
	return out, release
}

func schedule(prog, hhmm string) error {
	for name, text := range map[string]string{
		".service": "[Unit]\nDescription=Collects what is needed to rebuild the company after an attack\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=" + prog + " -collect\n",
		".timer":   "[Unit]\nDescription=Collects what is needed to rebuild the company every day\n\n[Timer]\nOnCalendar=*-*-* " + hhmm + ":00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
	} {
		// #nosec G306 -- unit files are readable by all and have no secrets.
		if err := os.WriteFile(unit+name, []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := command("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := command("systemctl", "enable", "ec-collect.timer"); err != nil {
		return err
	}
	return command("systemctl", "restart", "ec-collect.timer")
}

func unschedule() error {
	if _, err := os.Stat(unit + ".timer"); err != nil {
		return nil
	}
	if err := command("systemctl", "disable", "--now", "ec-collect.timer"); err != nil {
		return err
	}
	for _, name := range []string{".service", ".timer"} {
		if err := os.Remove(unit + name); err != nil {
			return err
		}
	}
	return command("systemctl", "daemon-reload")
}
