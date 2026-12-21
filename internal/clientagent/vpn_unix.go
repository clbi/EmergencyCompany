//go:build linux || darwin

package clientagent

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// vpnMTU suits most connections, also over PPPoE.
const vpnMTU = 1420

// unixTunnel runs wireguard-go in the agent.
type unixTunnel struct {
	sys *Unix

	mu   sync.Mutex
	dev  *device.Device
	name string
	cfg  *clientapi.VPN
}

// NewTunnel gives the computer's VPN tunnel.
func NewTunnel(sys System) Tunnel {
	u, ok := sys.(*Unix)
	if !ok {
		return nil
	}
	return &unixTunnel{sys: u}
}

func (t *unixTunnel) Interface() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.name
}

func (t *unixTunnel) Up(ctx context.Context, key wgtypes.Key, v clientapi.VPN) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	pub, err := wgtypes.ParseKey(v.ServerPublicKey)
	if err != nil {
		return fmt.Errorf("the server's key: %w", err)
	}
	// wireguard-go wants an IP address.
	host, port, err := net.SplitHostPort(v.Endpoint)
	if err != nil {
		return err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("look up %s: %v", host, err)
	}
	if t.dev == nil {
		name := TunnelName
		if t.sys.OS == clientapi.Darwin {
			name = "utun"
		}
		tdev, err := tun.CreateTUN(name, vpnMTU)
		if err != nil {
			return fmt.Errorf("create tunnel interface: %w", err)
		}
		if n, err := tdev.Name(); err == nil {
			name = n
		}
		t.dev = device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard-go: "))
		t.name = name
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\n",
		hex.EncodeToString(key[:]), hex.EncodeToString(pub[:]), net.JoinHostPort(ips[0].Unmap().String(), port))
	for _, r := range v.Routes {
		fmt.Fprintf(&b, "allowed_ip=%s\n", r)
	}
	if err := t.dev.IpcSet(b.String()); err != nil {
		t.closeLocked()
		return err
	}
	if err := t.dev.Up(); err != nil {
		t.closeLocked()
		return err
	}
	if t.cfg != nil && t.cfg.Domain != v.Domain {
		t.sys.tunnelCleanup(t.cfg)
	}
	t.cfg = &v
	return t.sys.tunnelCommands(ctx, t.name, v)
}

func (t *unixTunnel) Down(context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked()
	return nil
}

func (t *unixTunnel) closeLocked() {
	if t.dev != nil {
		t.dev.Close()
	}
	t.sys.tunnelCleanup(t.cfg)
	t.dev, t.name, t.cfg = nil, "", nil
}
