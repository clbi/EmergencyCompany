// Package addresses keeps the service addresses on a host's company network
// card. foretaget.yaml can place a service on another host than the router
// (ADR 0024); the service's own address then has to move with it. The router's
// firewall service keeps the addresses of the services on the router; this
// service keeps them on the other hosts.
//
// Addresses in Release are taken off the card, so that an address that has
// moved to another host is not on two cards at once.
package addresses

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration.
type Config struct {
	// Card is the network card to the company network, for example "br0".
	Card string `json:"card"`
	// Network is the company network, for example "10.20.0.0/24".
	Network string `json:"network"`
	// Addresses are set on the card, without prefix.
	Addresses []string `json:"addresses,omitempty"`
	// Release are taken off the card if they are there, without prefix.
	Release []string `json:"release,omitempty"`
}

var cardRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)

// Set is a validated configuration.
type Set struct {
	Card    string
	Add     []netip.Prefix
	Release []netip.Prefix
}

// Parse checks the configuration.
func (c Config) Parse() (Set, error) {
	var s Set
	var errs []error
	if !cardRE.MatchString(c.Card) {
		errs = append(errs, fmt.Errorf("invalid network card %q", c.Card))
	}
	n, err := netip.ParsePrefix(c.Network)
	if err != nil || !n.Addr().Is4() || n.Bits() < 8 || n.Bits() > 30 {
		return s, errors.Join(append(errs, fmt.Errorf("invalid network %q, give for example 10.20.0.0/24", c.Network))...)
	}
	n = n.Masked()
	s.Card = c.Card
	parse := func(list []string) []netip.Prefix {
		var out []netip.Prefix
		for _, a := range list {
			ad, err := netip.ParseAddr(a)
			if err != nil || !n.Contains(ad) || ad == n.Addr() {
				errs = append(errs, fmt.Errorf("the address %q is not in the network %s", a, n))
				continue
			}
			out = append(out, netip.PrefixFrom(ad, n.Bits()))
		}
		return out
	}
	s.Add, s.Release = parse(c.Addresses), parse(c.Release)
	for _, r := range s.Release {
		for _, a := range s.Add {
			if r.Addr() == a.Addr() {
				errs = append(errs, fmt.Errorf("the address %s is both set and released", r.Addr()))
			}
		}
	}
	return s, errors.Join(errs...)
}

// Ensure sets the addresses on the card, takes off the released ones and
// brings the card up.
func Ensure(s Set) error {
	link, err := netlink.LinkByName(s.Card)
	if err != nil {
		return err
	}
	for _, p := range s.Add {
		if err := netlink.AddrReplace(link, nlAddr(p)); err != nil {
			return fmt.Errorf("set %s on %s: %w", p, s.Card, err)
		}
	}
	if len(s.Release) > 0 {
		have, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		for _, h := range have {
			ip, ok := netip.AddrFromSlice(h.IP)
			if !ok {
				continue
			}
			for _, r := range s.Release {
				if ip.Unmap() == r.Addr() {
					if err := netlink.AddrDel(link, &h); err != nil {
						return fmt.Errorf("take %s off %s: %w", r.Addr(), s.Card, err)
					}
				}
			}
		}
	}
	return netlink.LinkSetUp(link)
}

func nlAddr(p netip.Prefix) *netlink.Addr {
	a := p.Addr().As4()
	return &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(p.Bits(), 32)}}
}

// Service keeps the addresses. It needs the host's network and CAP_NET_ADMIN.
var Service = svc.Service{
	Name:        "addresses",
	Description: "keeps the addresses of the services placed on this host on the company network card",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		s, err := cfg.Parse()
		if err != nil {
			return err
		}
		if err := Ensure(s); err != nil {
			return err
		}
		env.Log.Info("the service addresses are set", "card", s.Card, "addresses", len(s.Add), "released", len(s.Release))
		// systemd-networkd can remove addresses it did not set itself, so they
		// are checked regularly, as in the firewall service.
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				if err := Ensure(s); err != nil {
					env.Log.Warn("could not set the service addresses", "error", err)
				}
			}
		}
	},
}
