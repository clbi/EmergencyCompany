//go:build darwin

package collector

import (
	"fmt"
	"os"
	"path/filepath"
)

const plist = "/Library/LaunchDaemons/se.emergencycompany.collect.plist"

// DefaultDir is where the collection keeps its files.
func DefaultDir() string { return "/Library/Application Support/EmergencyCompany/collector" }

func sticks() ([]string, func()) {
	var out []string
	dirs, _ := filepath.Glob("/Volumes/*")
	for _, d := range dirs {
		if isStick(d) {
			out = append(out, d)
		}
	}
	return out, func() {}
}

func schedule(prog, hhmm string) error {
	var h, m int
	if _, err := fmt.Sscanf(hhmm, "%d:%d", &h, &m); err != nil {
		return err
	}
	// #nosec G306 -- launchd requires that others may read it; it has no secrets.
	if err := os.WriteFile(plist, []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>se.emergencycompany.collect</string>
<key>ProgramArguments</key><array><string>%s</string><string>-collect</string></array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>%d</integer><key>Minute</key><integer>%d</integer></dict>
</dict></plist>
`, prog, h, m)), 0o644); err != nil {
		return err
	}
	_ = command("launchctl", "bootout", "system", plist)
	return command("launchctl", "bootstrap", "system", plist)
}

func unschedule() error {
	if _, err := os.Stat(plist); err != nil {
		return nil
	}
	_ = command("launchctl", "bootout", "system", plist)
	return os.Remove(plist)
}
