//go:build unix

package netconfig

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

// MenuHint tells the technician where the menu is.
const MenuHint = "Wrong network settings? Press Alt+F2 (from the GUI: Ctrl+Alt+F2)."

const (
	menuUnit = "ec-network.service"
	menuPath = "/etc/systemd/system/" + menuUnit
)

// menuService shows ec-network on the machine's second console.
const menuService = `# Created by EmergencyCompany (ADR 0036).
[Unit]
Description=EmergencyCompany: the network settings on the machine's own screen
ConditionPathExists=/etc/emergencycompany/roll
ConditionPathExists=/dev/tty2
After=systemd-user-sessions.service
Conflicts=getty@tty2.service autovt@tty2.service
Before=getty.target

[Service]
ExecStart=/usr/local/bin/ec-network
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty2
TTYReset=yes
TTYVHangup=yes
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
`

// StartMenu starts the menu on the machine's own screen. The programs do it
// themselves instead of the image, so that machines that were installed before
// the menu existed get it with an update, which only replaces programs (ADR 0021).
func StartMenu(ctx context.Context, log *slog.Logger) {
	if b, err := os.ReadFile(menuPath); err != nil || string(b) != menuService {
		if err := writeFile(menuPath, []byte(menuService), 0o644); err != nil {
			log.Warn("the network menu could not be installed", "error", err)
			return
		}
		run(ctx, log, "daemon-reload")
	}
	run(ctx, log, "enable", menuUnit)
	run(ctx, log, "start", "--no-block", menuUnit)
}

func run(ctx context.Context, log *slog.Logger, args ...string) {
	if out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil {
		log.Warn("the network menu: systemctl "+args[0], "error", err, "output", strings.TrimSpace(string(out)))
	}
}
