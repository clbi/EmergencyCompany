//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/clbi/emergencycompany/internal/klientagent"
)

// The service on Mac (launchd) and Linux (systemd).
const (
	launchdLabel = "se.emergencycompany.ec-klient"
	launchdPlist = "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	systemdUnit  = "/etc/systemd/system/ec-klient.service"
)

// installService copies the program to /usr/local/bin and starts it as a
// service, which is restarted if it crashes (ADR 0015).
func installService() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(klientagent.BinPath), 0o755); err != nil {
		return err
	}
	if err := copyFile(src, klientagent.BinPath); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("xattr", "-d", "com.apple.quarantine", klientagent.BinPath).Run()
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + klientagent.BinPath + `</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/var/log/ec-klient.log</string>
</dict>
</plist>
`
		if err := os.WriteFile(launchdPlist, []byte(plist), 0o644); err != nil {
			return err
		}
		_ = exec.Command("launchctl", "bootout", "system/"+launchdLabel).Run()
		return run("launchctl", "bootstrap", "system", launchdPlist)
	}
	unit := `# Created by ec-klient install (EmergencyCompany).
[Unit]
Description=EmergencyCompany klientagent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + klientagent.BinPath + ` run
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(systemdUnit, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "ec-klient.service"); err != nil {
		return err
	}
	return run("systemctl", "restart", "ec-klient.service")
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runService(f func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return f(ctx)
}

func copyFile(src, dst string) error {
	if src == dst {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst+".ny", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(dst+".ny", dst)
}
