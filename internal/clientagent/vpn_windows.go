//go:build windows

package clientagent

// The tunnel on Windows (ADR 0018) is a tunnel service in WireGuard for Windows,
// which client management installs as a package. The service starts when the computer
// starts, before sign-in, and remains if the agent stops.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// wireguardExe is WireGuard for Windows.
var wireguardExe = filepath.Join(os.Getenv("ProgramFiles"), "WireGuard", "wireguard.exe")

const tunnelService = "WireGuardTunnel$" + TunnelName

type windowsTunnel struct{ dir string }

// NewTunnel gives the computer's VPN tunnel.
func NewTunnel(System) Tunnel {
	return &windowsTunnel{dir: filepath.Join(DefaultDir(), "vpn")}
}

func (t *windowsTunnel) Interface() string { return TunnelName }

func (t *windowsTunnel) conf() string { return filepath.Join(t.dir, TunnelName+".conf") }

func (t *windowsTunnel) Up(ctx context.Context, key wgtypes.Key, v clientapi.VPN) error {
	if _, err := os.Stat(wireguardExe); err != nil {
		return errors.New("WireGuard for Windows is not installed yet")
	}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return err
	}
	// Only SYSTEM and administrators may read the key.
	if err := protect(t.dir); err != nil {
		return fmt.Errorf("permissions on %s: %w", t.dir, err)
	}
	data := []byte(WGQuickConfig(key, v))
	old, _ := os.ReadFile(t.conf())
	exists, running := serviceState()
	if exists && bytes.Equal(old, data) {
		if running {
			return nil
		}
		return startService()
	}
	if exists {
		if err := wg(ctx, "/uninstalltunnelservice", TunnelName); err != nil {
			return err
		}
		waitGone()
	}
	if err := os.WriteFile(t.conf(), data, 0o600); err != nil {
		return err
	}
	return wg(ctx, "/installtunnelservice", t.conf())
}

func (t *windowsTunnel) Down(ctx context.Context) error {
	if exists, _ := serviceState(); !exists {
		return nil
	}
	if err := wg(ctx, "/uninstalltunnelservice", TunnelName); err != nil {
		return err
	}
	waitGone()
	return nil
}

func wg(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, wireguardExe, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("wireguard %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func protect(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func serviceState() (exists, running bool) {
	m, err := mgr.Connect()
	if err != nil {
		return false, false
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(tunnelService)
	if err != nil {
		return false, false
	}
	defer func() { _ = s.Close() }()
	st, err := s.Query()
	return true, err == nil && (st.State == svc.Running || st.State == svc.StartPending)
}

func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(tunnelService)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return s.Start()
}

// waitGone waits for the service to be removed, so that it can be created again.
func waitGone() {
	for range 30 {
		if exists, _ := serviceState(); !exists {
			return
		}
		time.Sleep(time.Second)
	}
}
