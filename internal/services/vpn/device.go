package vpn

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// mtu passar de flesta uppkopplingar, även över PPPoE.
const mtu = 1420

// PeerConfig är en motpart i tunneln.
type PeerConfig struct {
	PublicKey  wgtypes.Key
	AllowedIPs []netip.Prefix
	Endpoint   *net.UDPAddr
	Keepalive  int
}

// Device är ett WireGuard-gränssnitt.
type Device interface {
	// Configure ersätter nyckel, port och alla motparter.
	Configure(key wgtypes.Key, port int, peers []PeerConfig) error
	Close() error
	// Kind är "kärnan" eller "wireguard-go".
	Kind() string
}

// OpenDevice skapar gränssnittet name. Kärnans WireGuard används om den
// finns; annars wireguard-go i processen (kräver /dev/net/tun).
func OpenDevice(name string, userspace bool, log *slog.Logger) (Device, error) {
	if !userspace {
		d, err := openKernel(name)
		if err == nil {
			return d, nil
		}
		log.Info("WireGuard i kärnan saknas, använder wireguard-go", "fel", err)
	}
	return openUserspace(name)
}

type kernelDevice struct {
	name string
	link netlink.Link
	wg   *wgctrl.Client
}

func openKernel(name string) (*kernelDevice, error) {
	la := netlink.NewLinkAttrs()
	la.Name, la.MTU = name, mtu
	link := &netlink.Wireguard{LinkAttrs: la}
	if err := netlink.LinkAdd(link); err != nil && !errors.Is(err, syscall.EEXIST) {
		return nil, err
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	if l.Type() != "wireguard" {
		return nil, fmt.Errorf("%s finns redan men är inte WireGuard", name)
	}
	c, err := wgctrl.New()
	if err != nil {
		_ = netlink.LinkDel(l)
		return nil, err
	}
	return &kernelDevice{name: name, link: l, wg: c}, nil
}

func (d *kernelDevice) Kind() string { return "kärnan" }

func (d *kernelDevice) Configure(key wgtypes.Key, port int, peers []PeerConfig) error {
	cfg := wgtypes.Config{PrivateKey: &key, ListenPort: &port, ReplacePeers: true}
	for _, p := range peers {
		pc := wgtypes.PeerConfig{PublicKey: p.PublicKey, ReplaceAllowedIPs: true, Endpoint: p.Endpoint}
		for _, a := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, net.IPNet{IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Bits(), a.Addr().BitLen())})
		}
		if p.Keepalive > 0 {
			ka := secondsDuration(p.Keepalive)
			pc.PersistentKeepaliveInterval = &ka
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return d.wg.ConfigureDevice(d.name, cfg)
}

func (d *kernelDevice) Close() error {
	_ = d.wg.Close()
	return netlink.LinkDel(d.link)
}

type userspaceDevice struct {
	dev *device.Device
}

func openUserspace(name string) (*userspaceDevice, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("skapa tun-gränssnitt: %w", err)
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard-go: "))
	return &userspaceDevice{dev: dev}, nil
}

func (d *userspaceDevice) Kind() string { return "wireguard-go" }

// Configure använder wireguard-go:s textprotokoll (UAPI).
func (d *userspaceDevice) Configure(key wgtypes.Key, port int, peers []PeerConfig) error {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\nreplace_peers=true\n", hex.EncodeToString(key[:]), port)
	for _, p := range peers {
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(p.PublicKey[:]))
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
		if p.Endpoint != nil {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
	}
	if err := d.dev.IpcSet(b.String()); err != nil {
		return err
	}
	return d.dev.Up()
}

func (d *userspaceDevice) Close() error {
	d.dev.Close()
	return nil
}

// SetAddress ger gränssnittet adressen och slår på det.
func SetAddress(name string, addr netip.Prefix) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	a := &netlink.Addr{IPNet: &net.IPNet{IP: addr.Addr().AsSlice(), Mask: net.CIDRMask(addr.Bits(), addr.Addr().BitLen())}}
	if err := netlink.AddrReplace(l, a); err != nil {
		return err
	}
	return netlink.LinkSetUp(l)
}

func secondsDuration(s int) time.Duration { return time.Duration(s) * time.Second }
