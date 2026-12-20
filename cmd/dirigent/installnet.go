package main

// Installationens adresser (issue #97): dirigenten och värden får statiska
// adresser i installationsprogrammet innan planen frågar efter IP-nätet. Planens
// nät måste innehålla dem, annars hamnar routern, tjänsterna och DHCP i ett
// annat nät än maskinerna.

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// defaultSubnet är nätet som föreslås när inga installationsadresser är kända.
const defaultSubnet = "10.20.0.0/24"

// machineAddr är en installerad maskins adress i företagets nät.
type machineAddr struct {
	Who    string // "dirigenten" eller "värden <namn>"
	Addr   netip.Addr
	Prefix netip.Prefix // nätet adressen installerades i, om känt
}

// localAddrs ger maskinens egna privata IPv4-adresser med prefix.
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

// installedAddrs ger dirigentens och de parade värdarnas adresser.
func (env *Env) installedAddrs() (dirigent []machineAddr, hostsAt []machineAddr) {
	if env.LocalAddrs != nil {
		for _, p := range env.LocalAddrs() {
			dirigent = append(dirigent, machineAddr{Who: "dirigenten", Addr: p.Addr(), Prefix: p})
		}
	}
	if env.Hosts != nil {
		for _, h := range env.Hosts.List() {
			host, _, err := net.SplitHostPort(h.APIAddr)
			if err != nil {
				continue
			}
			if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
				hostsAt = append(hostsAt, machineAddr{Who: "värden " + h.Name, Addr: a.Unmap()})
			}
		}
	}
	return dirigent, hostsAt
}

// suggestSubnet föreslår nätet som dirigenten installerades i, om det också
// innehåller värdarna och duger som plan. Annars standardnätet.
func suggestSubnet(dirigent, hostsAt []machineAddr) string {
	for _, d := range dirigent {
		p := d.Prefix.Masked()
		if _, err := planAddresses(p.String()); err != nil {
			continue
		}
		if checkSubnet(p.String(), dirigent, hostsAt) == nil {
			return p.String()
		}
	}
	return defaultSubnet
}

// checkSubnet kontrollerar att nätet v innehåller dirigenten och värdarna och
// att ingen av dem har en adress som routern, tjänsterna eller DHCP ska använda.
func checkSubnet(v string, dirigent, hostsAt []machineAddr) error {
	ap, err := planAddresses(v)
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
			return fmt.Errorf("dirigenten installerades med adressen %s, som inte ligger i %s. Välj nätet dirigenten och värden installerades i (%s)",
				strings.Join(outside, ", "), ap.Subnet, suggestSubnet(dirigent, hostsAt))
		}
	}
	for _, h := range hostsAt {
		if !ap.Subnet.Contains(h.Addr) {
			return fmt.Errorf("%s installerades med adressen %s, som inte ligger i %s. Dirigent och värd måste ligga i planens nät; välj deras nät eller installera om dem", h.Who, h.Addr, ap.Subnet)
		}
		inside = append(inside, h)
	}
	for _, m := range inside {
		if m.Addr == ap.Router {
			return fmt.Errorf("%s har adressen %s, som routern ska ha. Installera om %s med en annan adress, till exempel .2 eller .3", m.Who, m.Addr, m.Who)
		}
		for name, a := range ap.Services {
			if m.Addr == a {
				return fmt.Errorf("%s har adressen %s, som tjänsten %s ska ha (.10–.19 är reserverade). Installera om %s med en annan adress, till exempel .2 eller .3", m.Who, m.Addr, name, m.Who)
			}
		}
		if m.Addr.Compare(ap.RangeStart) >= 0 && m.Addr.Compare(ap.RangeEnd) <= 0 {
			return fmt.Errorf("%s har adressen %s, som ligger i DHCP-intervallet %s–%s. Installera om %s med en adress under .10", m.Who, m.Addr, ap.RangeStart, ap.RangeEnd, m.Who)
		}
	}
	return nil
}

// oldNetWarnings varnar om en installerad maskin ligger i ett av det gamla
// nätets IP-nät från exportpaketet.
func oldNetWarnings(old []netip.Prefix, machines []machineAddr, suggestion string) []string {
	var out []string
	for _, m := range machines {
		for _, o := range old {
			if o.Contains(m.Addr) {
				w := fmt.Sprintf("%s är installerad med adressen %s, som ligger i det gamla nätet %s. Det nya nätet bör inte krocka med det gamla.", strings.ToUpper(m.Who[:1])+m.Who[1:], m.Addr, o)
				if suggestion != "" {
					w += " Installera om dirigent och värd i till exempel " + suggestion + " om det gamla nätet fortfarande finns kvar på samma kabel."
				}
				out = append(out, w)
				break
			}
		}
	}
	return out
}
