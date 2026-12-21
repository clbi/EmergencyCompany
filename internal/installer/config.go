package installer

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Role is the machine's role.
type Role string

// Roles.
const (
	Dirigent Role = "dirigent"
	Vard     Role = "vard"
)

// Network is the network setting for the installed machine.
type Network struct {
	// Interface is the network card facing the company's new network. Empty
	// means all wired cards (machines with a single card). The other cards get
	// DHCP, for example a card facing the internet on a host that becomes the
	// router.
	Interface string
	DHCP      bool
	Address   netip.Prefix // for example 10.20.0.2/24
	Gateway   netip.Addr   // may be invalid (none)
	DNS       []netip.Addr
}

// Config is everything written into the installed machine.
type Config struct {
	Role     Role
	Hostname string
	Network  Network
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostname checks a hostname.
func ValidHostname(s string) error {
	if !hostnameRE.MatchString(s) {
		return errors.New("the hostname may only contain a–z, 0–9 and hyphens, at most 63 characters")
	}
	return nil
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if c.Role != Dirigent && c.Role != Vard {
		return fmt.Errorf("unknown role %q", c.Role)
	}
	if err := ValidHostname(c.Hostname); err != nil {
		return err
	}
	if c.Network.Interface != "" && !ifaceRE.MatchString(c.Network.Interface) {
		return fmt.Errorf("invalid network card %q", c.Network.Interface)
	}
	if !c.Network.DHCP && !c.Network.Address.IsValid() {
		return errors.New("the static address is missing")
	}
	return nil
}

// fstab mounts the root writable (it grows to the whole disk) and /dev/shm
// without executables, devices and setuid (ADR 0016).
const fstab = "# Created by ec-install. The root is mounted writable and grows to the whole disk.\n" +
	"/dev/gpt-auto-root / auto rw,x-systemd.growfs 0 0\n" +
	"tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"

// Files returns the files to write into the target's root file system, with
// paths relative to the root.
func (c Config) Files() map[string]string {
	files := map[string]string{
		"etc/hostname":                      c.Hostname + "\n",
		"etc/emergencycompany/roll":         string(c.Role) + "\n",
		"etc/fstab":                         fstab,
		"etc/repart.d/50-root.conf":         "[Partition]\nType=root\n",
		"etc/systemd/network/10-ec.network": c.networkFile(),
	}
	if c.Role == Vard {
		// VMs are attached to the bridge br0, which gets the machine's address.
		files["etc/systemd/network/05-br0.netdev"] = "[NetDev]\nName=br0\nKind=bridge\n"
		files["etc/systemd/network/06-uplink.network"] = "[Match]\n" + c.match() + "\n[Network]\nBridge=br0\n"
	}
	return files
}

// Links returns the symlinks to create (path -> target) that enable the
// role's service.
func (c Config) Links() map[string]string {
	svc := "ec-" + string(c.Role) + ".service"
	if c.Role == Vard {
		svc = "ec-vardagent.service"
	}
	links := map[string]string{
		"etc/systemd/system/multi-user.target.wants/" + svc: "/usr/lib/systemd/system/" + svc,
	}
	if c.Role == Dirigent {
		// The GUI is also shown on the conductor's own screen.
		links["etc/systemd/system/multi-user.target.wants/ec-kiosk.service"] = "/usr/lib/systemd/system/ec-kiosk.service"
		// The conductor has its own firewall that only lets in the GUI and the
		// hosts' announcements (ADR 0016).
		links["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"] = "/usr/lib/systemd/system/ec-brandvagg.service"
	}
	return links
}

func (c Config) match() string {
	if c.Network.Interface != "" {
		return "Name=" + c.Network.Interface + "\n"
	}
	return "Type=ether\nName=en* eth*\n"
}

func (c Config) networkFile() string {
	var b strings.Builder
	b.WriteString("[Match]\n")
	if c.Role == Vard {
		b.WriteString("Name=br0\n")
	} else {
		b.WriteString(c.match())
	}
	b.WriteString("\n[Network]\n")
	if c.Network.DHCP {
		b.WriteString("DHCP=yes\n")
	} else {
		fmt.Fprintf(&b, "Address=%s\n", c.Network.Address)
		if c.Network.Gateway.IsValid() {
			fmt.Fprintf(&b, "Gateway=%s\n", c.Network.Gateway)
		}
		for _, d := range c.Network.DNS {
			fmt.Fprintf(&b, "DNS=%s\n", d)
		}
	}
	return b.String()
}

// WriteRoot writes the configuration into a mounted root file system.
func (c Config) WriteRoot(root string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	for rel, content := range c.Files() {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
	}
	for rel, target := range c.Links() {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		_ = os.Remove(p)
		if err := os.Symlink(target, p); err != nil {
			return err
		}
	}
	// The installed machine gets its own machine ID at first boot.
	_ = os.Remove(filepath.Join(root, "etc/machine-id"))
	return os.WriteFile(filepath.Join(root, "etc/machine-id"), []byte("uninitialized\n"), 0o444)
}

// SuggestedAddress is the address the installer suggests for the role in the
// default network 10.20.0.0/24: the host (which becomes the router) gets .2
// and the conductor .3. The router takes .1 once the plan has run, and the
// services .10–.19.
func SuggestedAddress(r Role) netip.Prefix {
	if r == Vard {
		return netip.MustParsePrefix("10.20.0.2/24")
	}
	return netip.MustParsePrefix("10.20.0.3/24")
}

// SuggestedGateway is the gateway and DNS suggested for an address. The
// conductor reaches the internet (for example Microsoft 365) through the
// router, which gets the network's first address. The host is the router
// itself and has no gateway on the LAN.
func SuggestedGateway(r Role, addr netip.Prefix) netip.Addr {
	if r == Vard || !addr.IsValid() || !addr.Addr().Is4() {
		return netip.Addr{}
	}
	return addr.Masked().Addr().Next()
}
