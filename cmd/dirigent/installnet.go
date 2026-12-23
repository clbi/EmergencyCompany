package main

// The installation's addresses (issue #97): the conductor and the host get static
// addresses in the installer before the plan asks for the IP network. The plan's
// network must contain them, otherwise the router, the services and DHCP end up in
// another network than the machines.

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/clbi/emergencycompany/internal/conductor"
)

// defaultSubnet is the network suggested when no installation addresses are known.
const defaultSubnet = "10.20.0.0/24"

// machineAddr is an installed machine's address in the company network.
type machineAddr struct {
	Who    string // "the conductor" or "the host <name>"
	Addr   netip.Addr
	Prefix netip.Prefix // the network the address was installed in, if known
}

// localAddrs gives the machine's own private IPv4 addresses with prefix.
func localAddrs() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := ipn.Mask.Size()
		if ip.Is4() && ip.IsPrivate() && !ip.IsLoopback() {
			out = append(out, netip.PrefixFrom(ip, ones))
		}
	}
	return out
}

// installedAddrs gives the addresses of the conductor and the paired hosts.
func (env *Env) installedAddrs() (dirigent []machineAddr, hostsAt []machineAddr) {
	if env.LocalAddrs != nil {
		for _, p := range env.LocalAddrs() {
			dirigent = append(dirigent, machineAddr{Who: "the conductor", Addr: p.Addr(), Prefix: p})
		}
	}
	if env.Hosts != nil {
		for _, h := range env.Hosts.List() {
			host, _, err := net.SplitHostPort(h.APIAddr)
			if err != nil {
				continue
			}
			if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
				hostsAt = append(hostsAt, machineAddr{Who: "the host " + h.Name, Addr: a.Unmap()})
			}
		}
	}
	return dirigent, hostsAt
}

// suggestSubnet suggests the network the conductor was installed in, if it also
// contains the hosts and works as a plan. Otherwise the default network.
func suggestSubnet(dirigent, hostsAt []machineAddr) string {
	for _, d := range dirigent {
		p := d.Prefix.Masked()
		if _, err := conductor.PlanAddresses(p.String()); err != nil {
			continue
		}
		if checkSubnet(p.String(), dirigent, hostsAt) == nil {
			return p.String()
		}
	}
	return defaultSubnet
}

// checkSubnet checks that the network v contains the conductor and the hosts and
// that none of them has an address the router, the services or DHCP will use.
func checkSubnet(v string, dirigent, hostsAt []machineAddr) error {
	ap, err := conductor.PlanAddresses(v)
	if err != nil {
		return err
	}
	var inside []machineAddr
	if len(dirigent) > 0 {
		var outside []string
		for _, d := range dirigent {
			if ap.Subnet.Contains(d.Addr) {
				inside = append(inside, d)
			} else {
				outside = append(outside, d.Addr.String())
			}
		}
		if len(inside) == 0 {
			return fmt.Errorf("the conductor has the address %s, which is not in %s. Choose the network the conductor and the host are in (%s), or change their addresses on the Network page",
				strings.Join(outside, ", "), ap.Subnet, suggestSubnet(dirigent, hostsAt))
		}
	}
	for _, h := range hostsAt {
		if !ap.Subnet.Contains(h.Addr) {
			return fmt.Errorf("%s has the address %s, which is not in %s. The conductor and the host must be in the plan's network; choose their network, or change their addresses on the Network page", h.Who, h.Addr, ap.Subnet)
		}
		inside = append(inside, h)
	}
	for _, m := range inside {
		if m.Addr == ap.Router {
			return fmt.Errorf("%s has the address %s, which the router is to have. Change the address on the Network page, for example to .2 or .3", m.Who, m.Addr)
		}
		for name, a := range ap.Services {
			if m.Addr == a {
				return fmt.Errorf("%s has the address %s, which the service %s is to have (.10–.25 are reserved). Change the address on the Network page, for example to .2 or .3", m.Who, m.Addr, name)
			}
		}
		if m.Addr.Compare(ap.RangeStart) >= 0 && m.Addr.Compare(ap.RangeEnd) <= 0 {
			return fmt.Errorf("%s has the address %s, which is in the DHCP range %s–%s. Change the address on the Network page to one below .10", m.Who, m.Addr, ap.RangeStart, ap.RangeEnd)
		}
	}
	return nil
}

// oldNetWarnings warns if an installed machine is in one of the old
// network's IP networks from the export package.
func oldNetWarnings(old []netip.Prefix, machines []machineAddr, suggestion string) []string {
	var out []string
	for _, m := range machines {
		for _, o := range old {
			if o.Contains(m.Addr) {
				w := fmt.Sprintf("%s is installed with the address %s, which is in the old network %s. The new network should not clash with the old one.", strings.ToUpper(m.Who[:1])+m.Who[1:], m.Addr, o)
				if suggestion != "" {
					w += " Change the conductor and the host to for example " + suggestion + " on the Network page if the old network is still on the same cable."
				}
				out = append(out, w)
				break
			}
		}
	}
	return out
}
