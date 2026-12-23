// Package netconfig is an installed machine's network settings: the network
// card to the company network, the address, the gateway and the DNS servers.
// The installer writes them, and the conductor, the host agent and the menu on
// the machine's own screen (ec-network) can change them afterwards (ADR 0036).
//
// The settings are systemd-networkd files. Manager changes them on a running
// machine and puts the old ones back if nobody confirms the new ones.
package netconfig

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Dir is where the files are on an installed machine.
const Dir = "/etc/systemd/network"

// Bridge is the bridge a host has its LAN card in, so that VMs can join it.
const Bridge = "br0"

// The files that belong to the settings.
const (
	bridgeFile  = "05-br0.netdev"
	uplinkFile  = "06-uplink.network"
	networkFile = "10-ec.network"
	othersFile  = "11-ec-other.network"
)

var allFiles = []string{bridgeFile, uplinkFile, networkFile, othersFile}

// Network is a machine's network settings.
type Network struct {
	// Interface is the network card facing the company's new network. Empty
	// means all wired cards (machines with a single card). The other cards get
	// DHCP, for example a card facing the internet on a host that becomes the
	// router.
	Interface string       `json:"interface"`
	DHCP      bool         `json:"dhcp"`
	Address   netip.Prefix `json:"address"` // for example 10.20.0.2/24
	Gateway   netip.Addr   `json:"gateway"` // may be invalid (none)
	DNS       []netip.Addr `json:"dns"`
}

// Pending is an unconfirmed change, as others see it.
type Pending struct {
	New  Network `json:"new"`
	Left int     `json:"left"` // seconds until the old settings come back
}

// Equal says whether n and o are the same settings.
func (n Network) Equal(o Network) bool {
	return n.Interface == o.Interface && n.DHCP == o.DHCP && n.Address == o.Address && n.Gateway == o.Gateway && slices.Equal(n.DNS, o.DNS)
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

// Validate checks what must hold for any machine, also in the installer.
func (n Network) Validate() error {
	if n.Interface != "" && !ifaceRE.MatchString(n.Interface) {
		return fmt.Errorf("invalid network card %q", n.Interface)
	}
	if !n.DHCP && !n.Address.IsValid() {
		return errors.New("the static address is missing")
	}
	return nil
}

// ValidateChange is Validate with the checks for a change on a running
// machine, where a mistake cuts it off.
func (n Network) ValidateChange() error {
	if err := n.Validate(); err != nil {
		return err
	}
	if n.DHCP {
		return nil
	}
	a := n.Address
	switch {
	case !a.Addr().Is4():
		return errors.New("use an IPv4 address with prefix, for example 10.20.0.2/24")
	case !a.Addr().IsPrivate():
		return fmt.Errorf("%s is not a private address (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)", a.Addr())
	case a.Bits() < 8 || a.Bits() > 30:
		return errors.New("the prefix must be between /8 and /30, for example /24")
	case a.Addr() == a.Masked().Addr() || a.Addr() == lastAddr(a):
		return fmt.Errorf("%s is the network's own address or its broadcast address, not a machine's", a.Addr())
	}
	if g := n.Gateway; g.IsValid() {
		if !a.Contains(g) {
			return fmt.Errorf("the gateway %s is not in the network %s", g, a.Masked())
		}
		if g == a.Addr() {
			return errors.New("the gateway cannot be the machine's own address")
		}
	}
	for _, d := range n.DNS {
		if !d.Is4() || d.IsUnspecified() {
			return fmt.Errorf("invalid DNS server %s", d)
		}
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// otherCardsOff matches the cards that 10-ec.network did not match and keeps
// them down without addresses.
const otherCardsOff = "# Created by EmergencyCompany. The conductor only uses the LAN card (10-ec.network).\n" +
	"[Match]\nType=ether\n\n[Link]\nActivationPolicy=down\n\n" +
	"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"

func (n Network) match() string {
	if n.Interface != "" {
		return "Name=" + n.Interface + "\n"
	}
	return "Type=ether\nName=en* eth*\n"
}

// Files gives the files in Dir for the settings. host says that the machine
// runs the host agent, alone or together with the conductor.
func (n Network) Files(host bool) map[string]string {
	files := map[string]string{networkFile: n.network(host)}
	if host {
		// VMs are attached to the bridge br0, which gets the machine's address.
		files[bridgeFile] = "[NetDev]\nName=" + Bridge + "\nKind=bridge\n"
		files[uplinkFile] = "[Match]\n" + n.match() + "\n[Network]\nBridge=" + Bridge + "\n"
	} else if n.Interface != "" {
		// A conductor belongs only to the company network and reaches the
		// internet via the router. Its other cards are turned off instead of
		// getting DHCP from the image's 90-dhcp.network: otherwise it gets an
		// address in the old or external network, the GUI is reachable there
		// and the plan can suggest that network.
		files[othersFile] = otherCardsOff
	}
	return files
}

func (n Network) network(host bool) string {
	var b strings.Builder
	b.WriteString("[Match]\n")
	if host {
		b.WriteString("Name=" + Bridge + "\n")
	} else {
		b.WriteString(n.match())
	}
	b.WriteString("\n[Network]\n")
	if n.DHCP {
		b.WriteString("DHCP=yes\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Address=%s\n", n.Address)
	if host {
		// The bridge gets its address even without a cable in the LAN
		// card. Otherwise a conductor on the same machine cannot reach
		// the host agent on the LAN address, and the services do not
		// start, until the cable is in.
		b.WriteString("ConfigureWithoutCarrier=yes\n")
	}
	if n.Gateway.IsValid() {
		fmt.Fprintf(&b, "Gateway=%s\n", n.Gateway)
	}
	for _, d := range n.DNS {
		fmt.Fprintf(&b, "DNS=%s\n", d)
	}
	return b.String()
}

// Read reads the settings back from the files in dir.
func Read(dir string, host bool) (Network, error) {
	var n Network
	b, err := os.ReadFile(filepath.Join(dir, networkFile))
	if err != nil {
		return n, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "DHCP":
			n.DHCP = v == "yes" || v == "ipv4"
		case "Address":
			n.Address, err = netip.ParsePrefix(v)
		case "Gateway":
			n.Gateway, err = netip.ParseAddr(v)
		case "DNS":
			var a netip.Addr
			if a, err = netip.ParseAddr(v); err == nil {
				n.DNS = append(n.DNS, a)
			}
		}
		if err != nil {
			return n, fmt.Errorf("%s: %w", networkFile, err)
		}
	}
	if host {
		if b, err = os.ReadFile(filepath.Join(dir, uplinkFile)); err != nil {
			return n, err
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Name="); ok && ifaceRE.MatchString(v) {
			n.Interface = v
		}
	}
	return n, nil
}

// String is the settings in one line.
func (n Network) String() string {
	card := n.Interface
	if card == "" {
		card = "all wired cards"
	}
	if n.DHCP {
		return "DHCP on " + card
	}
	s := n.Address.String() + " on " + card
	if n.Gateway.IsValid() {
		s += ", gateway " + n.Gateway.String()
	} else {
		s += ", no gateway"
	}
	if len(n.DNS) > 0 {
		var d []string
		for _, a := range n.DNS {
			d = append(d, a.String())
		}
		s += ", DNS " + strings.Join(d, " ")
	}
	return s
}
