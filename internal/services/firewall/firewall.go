// Package firewall makes the host the router between the company network (LAN) and
// the internet (WAN). It adds nftables rules via netlink:
//
//   - Incoming from WAN is denied, except replies to own traffic, ICMP, DHCP replies
//     and the openings the conductor has decided (OpenPorts).
//   - Traffic from LAN out to WAN is allowed and NATed (masquerade).
//   - Traffic from WAN in to LAN is only allowed as replies or via
//     port forwards (Forwards).
//
// Other traffic on the host (between containers, VMs and LAN) is left alone so
// that the firewall only controls the border to the internet. The rules remain if
// the service stops, so that the border is not opened by mistake.
//
// IP forwarding is turned on by the host agent (Workload.IPForward), since
// /proc/sys is read-only in the container.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration.
type Config struct {
	// WAN is the network card towards the internet, for example "enp1s0".
	WAN string `json:"wan"`
	// LAN is the network card towards the company network, for example "enp2s0".
	LAN string `json:"lan"`
	// LANAddress is the router's address in the LAN with prefix, for example
	// "10.20.0.1/24". It is set on the LAN card if it is missing. The network that is NATed
	// is worked out from it.
	LANAddress string `json:"lanAddress"`
	// ServiceAddresses are more addresses in the LAN that are set on the LAN card, for
	// services with their own address (for example id and chatt), without prefix.
	ServiceAddresses []string `json:"serviceAddresses,omitempty"`
	// ReleaseAddresses are service addresses that are taken off the LAN card if they
	// are there, since company.yaml has placed their services on another host (ADR 0024).
	ReleaseAddresses []string `json:"releaseAddresses,omitempty"`
	// ReleaseNetworks are networks the company has left (ADR 0036). All addresses
	// in them are taken off the LAN card.
	ReleaseNetworks []string `json:"releaseNetworks,omitempty"`
	// OpenPorts are services on the host that should be reachable from the internet.
	OpenPorts []Port `json:"openPorts,omitempty"`
	// ContainerOut are ports on the internet that containers with a network of
	// their own on the router may connect to, for example the mail server.
	// Without it they only reach the LAN.
	ContainerOut []Port `json:"containerOut,omitempty"`
	// Forwards forward traffic from the internet to a computer in the LAN.
	Forwards []Forward `json:"forwards,omitempty"`
}

// Port is an opening in the firewall.
type Port struct {
	Proto string `json:"proto"` // "tcp" or "udp"
	Port  uint16 `json:"port"`
}

// Forward is a port forward from WAN to an address in the LAN.
type Forward struct {
	Proto string `json:"proto"`
	Port  uint16 `json:"port"`
	// To is the target in the LAN, for example "10.20.0.10:443". Without a port, Port is used.
	To string `json:"to"`
}

var ifnameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)

// rules is a validated configuration.
type rules struct {
	wan, lan string
	lanAddr  netip.Prefix
	extra    []netip.Prefix
	release  []netip.Prefix
	leave    []netip.Prefix
	open     []Port
	out      []Port
	forwards []forward
}

type forward struct {
	proto uint8
	port  uint16
	to    netip.AddrPort
}

func protoNum(p string) (uint8, error) {
	switch strings.ToLower(p) {
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	}
	return 0, fmt.Errorf("unknown protocol %q, use tcp or udp", p)
}

func (c Config) validate() (rules, error) {
	var r rules
	var errs []error
	if !ifnameRE.MatchString(c.WAN) {
		errs = append(errs, fmt.Errorf("invalid WAN card %q", c.WAN))
	}
	if !ifnameRE.MatchString(c.LAN) {
		errs = append(errs, fmt.Errorf("invalid LAN card %q", c.LAN))
	}
	if c.WAN == c.LAN && c.WAN != "" {
		errs = append(errs, errors.New("WAN and LAN cannot be the same card"))
	}
	p, err := netip.ParsePrefix(c.LANAddress)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Addr() == p.Masked().Addr() {
		errs = append(errs, fmt.Errorf("invalid LAN address %q, give for example 10.20.0.1/24", c.LANAddress))
	}
	r.wan, r.lan, r.lanAddr = c.WAN, c.LAN, p
	for _, a := range c.ServiceAddresses {
		ad, err := netip.ParseAddr(a)
		if err != nil || !p.Masked().Contains(ad) || ad == p.Addr() || ad == p.Masked().Addr() {
			errs = append(errs, fmt.Errorf("the service address %q is not in the LAN %s", a, p.Masked()))
			continue
		}
		r.extra = append(r.extra, netip.PrefixFrom(ad, p.Bits()))
	}
	for _, a := range c.ReleaseAddresses {
		ad, err := netip.ParseAddr(a)
		if err != nil || !p.Masked().Contains(ad) || ad == p.Addr() || slices.Contains(c.ServiceAddresses, a) {
			errs = append(errs, fmt.Errorf("the address %q cannot be released", a))
			continue
		}
		r.release = append(r.release, netip.PrefixFrom(ad, p.Bits()))
	}
	for _, n := range c.ReleaseNetworks {
		old, err := netip.ParsePrefix(n)
		if err != nil || old.Overlaps(p) {
			errs = append(errs, fmt.Errorf("the network %q cannot be released", n))
			continue
		}
		r.leave = append(r.leave, old)
	}
	ports := func(in []Port) (out []Port) {
		for _, o := range in {
			if _, err := protoNum(o.Proto); err != nil || o.Port == 0 {
				errs = append(errs, fmt.Errorf("invalid opening %s/%d", o.Proto, o.Port))
				continue
			}
			out = append(out, Port{Proto: strings.ToLower(o.Proto), Port: o.Port})
		}
		return out
	}
	r.open, r.out = ports(c.OpenPorts), ports(c.ContainerOut)
	for _, f := range c.Forwards {
		proto, err := protoNum(f.Proto)
		if err != nil || f.Port == 0 {
			errs = append(errs, fmt.Errorf("invalid forward %s/%d", f.Proto, f.Port))
			continue
		}
		to, err := netip.ParseAddrPort(f.To)
		if err != nil {
			a, aerr := netip.ParseAddr(f.To)
			if aerr != nil {
				errs = append(errs, fmt.Errorf("invalid target %q for %s/%d", f.To, f.Proto, f.Port))
				continue
			}
			to = netip.AddrPortFrom(a, f.Port)
		}
		if !to.Addr().Is4() || !p.Contains(to.Addr()) {
			errs = append(errs, fmt.Errorf("the target %s is not in the LAN %s", to.Addr(), p.Masked()))
			continue
		}
		r.forwards = append(r.forwards, forward{proto: proto, port: f.Port, to: to})
	}
	return r, errors.Join(errs...)
}

// Service is the firewall and router service. It needs the host's network and
// CAP_NET_ADMIN.
var Service = svc.Service{
	Name:        "firewall",
	Description: "firewall and router between the LAN and the internet (nftables)",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		r, err := cfg.validate()
		if err != nil {
			return err
		}
		for _, name := range []string{r.wan, r.lan} {
			if _, err := net.InterfaceByName(name); err != nil {
				return fmt.Errorf("the network card %s does not exist: %w", name, err)
			}
		}
		if err := ensureLANAddresses(r); err != nil {
			return fmt.Errorf("could not set the LAN address: %w", err)
		}
		if err := apply(r); err != nil {
			return fmt.Errorf("could not add firewall rules: %w", err)
		}
		env.Log.Info("the firewall is active", "wan", r.wan, "lan", r.lan, "lanAddress", r.lanAddr.String(), "service_addresses", len(r.extra),
			"openings", len(r.open), "forwards", len(r.forwards))
		// systemd-networkd can remove addresses it did not set itself when it
		// reconfigures the card, so the LAN address is checked regularly.
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				env.Log.Info("the service is stopping, the rules remain")
				return nil
			case <-tick.C:
				if err := ensureLANAddresses(r); err != nil {
					env.Log.Warn("could not set the LAN address", "error", err)
				}
			}
		}
	},
}
