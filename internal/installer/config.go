package installer

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clbi/emergencycompany/internal/role"
)

// Role is the machine's role.
type Role string

// Roles.
const (
	Conductor Role = "dirigent"
	Host      Role = "vard"
	// ConductorAndHost is both roles on the same machine (ADR 0023), for
	// small companies with a single server.
	ConductorAndHost Role = role.SammaMaskin
)

// RunsConductor says whether the role runs the conductor.
func (r Role) RunsConductor() bool { return r == Conductor || r == ConductorAndHost }

// RunsHost says whether the role runs the host agent.
func (r Role) RunsHost() bool { return r == Host || r == ConductorAndHost }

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
	// Keyboard is the XKB layout for the GUI on the conductor's screen, for
	// example "se". Empty means the image's default (Swedish).
	Keyboard string
}

// Keyboard is a keyboard layout the installer offers.
type Keyboard struct {
	Layout string // XKB layout
	Name   string
}

// Keyboards are the layouts the installer offers, the default first.
var Keyboards = []Keyboard{
	{"se", "Swedish"}, {"us", "US English"}, {"gb", "UK English"}, {"no", "Norwegian"},
	{"dk", "Danish"}, {"fi", "Finnish"}, {"de", "German"}, {"fr", "French"},
}

var keyboardRE = regexp.MustCompile(`^[a-z]{2,3}$`)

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
	if !c.Role.RunsConductor() && !c.Role.RunsHost() {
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
	if c.Keyboard != "" && !keyboardRE.MatchString(c.Keyboard) {
		return fmt.Errorf("invalid keyboard layout %q", c.Keyboard)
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
	if c.Role.RunsHost() {
		// VMs are attached to the bridge br0, which gets the machine's address.
		files["etc/systemd/network/05-br0.netdev"] = "[NetDev]\nName=br0\nKind=bridge\n"
		files["etc/systemd/network/06-uplink.network"] = "[Match]\n" + c.match() + "\n[Network]\nBridge=br0\n"
	}
	if c.Keyboard != "" && c.Role.RunsConductor() {
		// The kiosk (cage) reads the layout from XKB_DEFAULT_LAYOUT.
		files["etc/systemd/system/ec-kiosk.service.d/keyboard.conf"] =
			"# Created by ec-install: the keyboard layout on the conductor's screen.\n[Service]\nEnvironment=XKB_DEFAULT_LAYOUT=" + c.Keyboard + "\n"
	}
	if c.Role == Conductor && c.Network.Interface != "" {
		// A conductor belongs only to the company network and reaches the
		// internet via the router. Its other cards are turned off instead of
		// getting DHCP from the image's 90-dhcp.network: otherwise it gets an
		// address in the old or external network, the GUI is reachable there
		// and the plan can suggest that network.
		files["etc/systemd/network/11-ec-other.network"] = otherCardsOff
	}
	return files
}

// Links returns the symlinks to create (path -> target) that enable the
// role's service.
func (c Config) Links() map[string]string {
	links := map[string]string{}
	wants := func(target, svc string) {
		links["etc/systemd/system/"+target+".wants/"+svc] = "/usr/lib/systemd/system/" + svc
	}
	if c.Role.RunsHost() {
		wants("multi-user.target", "ec-vardagent.service")
	}
	if c.Role.RunsConductor() {
		wants("multi-user.target", "ec-dirigent.service")
		// The GUI is also shown on the conductor's own screen.
		wants("multi-user.target", "ec-kiosk.service")
	}
	if c.Role == Conductor {
		// The conductor has its own firewall that only lets in the GUI and the
		// hosts' announcements (ADR 0016). On a machine that is also a host,
		// the host's firewall does that instead (ADR 0023): two tables with
		// policy drop would stop both the services and the routing.
		wants("sysinit.target", "ec-brandvagg.service")
	}
	return links
}

// otherCardsOff matches the cards that 10-ec.network did not match and keeps
// them down without addresses.
const otherCardsOff = "# Created by ec-install. The conductor only uses the LAN card (10-ec.network).\n" +
	"[Match]\nType=ether\n\n[Link]\nActivationPolicy=down\n\n" +
	"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"

func (c Config) match() string {
	if c.Network.Interface != "" {
		return "Name=" + c.Network.Interface + "\n"
	}
	return "Type=ether\nName=en* eth*\n"
}

func (c Config) networkFile() string {
	var b strings.Builder
	b.WriteString("[Match]\n")
	if c.Role.RunsHost() {
		b.WriteString("Name=br0\n")
	} else {
		b.WriteString(c.match())
	}
	b.WriteString("\n[Network]\n")
	if c.Network.DHCP {
		b.WriteString("DHCP=yes\n")
	} else {
		fmt.Fprintf(&b, "Address=%s\n", c.Network.Address)
		if c.Role.RunsHost() {
			// The bridge gets its address even without a cable in the LAN
			// card. Otherwise a conductor on the same machine cannot reach
			// the host agent on the LAN address, and the services do not
			// start, until the cable is in.
			b.WriteString("ConfigureWithoutCarrier=yes\n")
		}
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
// services .10–.25. A machine with both roles is a host and gets .2.
func SuggestedAddress(r Role) netip.Prefix {
	if r.RunsHost() {
		return netip.MustParsePrefix("10.20.0.2/24")
	}
	return netip.MustParsePrefix("10.20.0.3/24")
}

// SuggestedGateway is the gateway and DNS suggested for an address. The
// conductor reaches the internet (for example Microsoft 365) through the
// router, which gets the network's first address. The host is the router
// itself and has no gateway on the LAN.
func SuggestedGateway(r Role, addr netip.Prefix) netip.Addr {
	if r.RunsHost() || !addr.IsValid() || !addr.Addr().Is4() {
		return netip.Addr{}
	}
	return addr.Masked().Addr().Next()
}
