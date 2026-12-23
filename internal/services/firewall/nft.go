package firewall

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/clbi/emergencycompany/internal/services/addresses"
)

// Table names. Everything we add is in these so that we can replace the rules
// atomically without touching others' (for example Podman's).
const (
	filterTable = "ec_firewall"
	natTable    = "ec_nat"
)

// apply replaces our tables with rules for r in a single transaction.
func apply(r rules) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	return applyConn(c, r)
}

func applyConn(c *nftables.Conn, r rules) error {
	existing, err := c.ListTables()
	if err != nil {
		return err
	}
	for _, t := range existing {
		if (t.Name == filterTable && t.Family == nftables.TableFamilyINet) || (t.Name == natTable && t.Family == nftables.TableFamilyIPv4) {
			c.DelTable(t)
		}
	}

	accept := nftables.ChainPolicyAccept
	ft := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: filterTable})
	input := c.AddChain(&nftables.Chain{Name: "input", Table: ft, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	fwd := c.AddChain(&nftables.Chain{Name: "forward", Table: ft, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept})

	add := func(ch *nftables.Chain, exprs ...[]expr.Any) {
		var all []expr.Any
		for _, e := range exprs {
			all = append(all, e...)
		}
		c.AddRule(&nftables.Rule{Table: ft, Chain: ch, Exprs: all})
	}

	// Nobody on the internet side addresses the LAN directly. It is stopped
	// before Podman's DNAT, which would otherwise make a port that is published
	// on a service address look like one that is meant for the internet.
	raw := c.AddChain(&nftables.Chain{Name: "prerouting", Table: ft, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityMangle, Policy: &accept})
	add(raw, iif(r.wan), []expr.Any{&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}}}, daddrIn(r.lanAddr.Masked()), verdict(expr.VerdictDrop))

	// input: from WAN only replies, ICMP, DHCP replies and openings are let in.
	add(input, iif(r.wan), ctState(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), verdict(expr.VerdictAccept))
	add(input, iif(r.wan), ctState(expr.CtStateBitINVALID), verdict(expr.VerdictDrop))
	add(input, iif(r.wan), l4(unix.IPPROTO_ICMP), verdict(expr.VerdictAccept))
	add(input, iif(r.wan), l4(unix.IPPROTO_ICMPV6), verdict(expr.VerdictAccept))
	add(input, iif(r.wan), l4(unix.IPPROTO_UDP), dport(68), verdict(expr.VerdictAccept))  // DHCPv4-klient
	add(input, iif(r.wan), l4(unix.IPPROTO_UDP), dport(546), verdict(expr.VerdictAccept)) // DHCPv6-klient
	for _, o := range r.open {
		p, _ := protoNum(o.Proto)
		add(input, iif(r.wan), l4(p), dport(o.Port), verdict(expr.VerdictAccept))
	}
	add(input, iif(r.wan), verdict(expr.VerdictDrop))

	// forward: LAN out to WAN is allowed, containers only to the ports they
	// need, and WAN in only as replies or via DNAT.
	add(fwd, iif(r.wan), ctState(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), verdict(expr.VerdictAccept))
	add(fwd, iif(r.wan), ctStatus(0x20 /* IPS_DST_NAT */), verdict(expr.VerdictAccept))
	add(fwd, iif(r.wan), verdict(expr.VerdictDrop))
	add(fwd, iif(r.lan), oif(r.wan), verdict(expr.VerdictAccept))
	// The answers from a container whose port Podman has published.
	add(fwd, oif(r.wan), ctState(expr.CtStateBitESTABLISHED), verdict(expr.VerdictAccept))
	for _, o := range r.out {
		p, _ := protoNum(o.Proto)
		add(fwd, oif(r.wan), l4(p), dport(o.Port), verdict(expr.VerdictAccept))
	}
	add(fwd, oif(r.wan), verdict(expr.VerdictDrop))

	// NAT (only IPv4).
	nt := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: natTable})
	pre := c.AddChain(&nftables.Chain{Name: "prerouting", Table: nt, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest})
	post := c.AddChain(&nftables.Chain{Name: "postrouting", Table: nt, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource})
	subnet := r.lanAddr.Masked()
	c.AddRule(&nftables.Rule{Table: nt, Chain: post, Exprs: concat(oif(r.wan), saddrIn(subnet), []expr.Any{&expr.Masq{}})})
	for _, f := range r.forwards {
		ip := f.to.Addr().As4()
		port := make([]byte, 2)
		binary.BigEndian.PutUint16(port, f.to.Port())
		c.AddRule(&nftables.Rule{Table: nt, Chain: pre, Exprs: concat(iif(r.wan), l4(f.proto), dport(f.port), []expr.Any{
			&expr.Immediate{Register: 1, Data: ip[:]},
			&expr.Immediate{Register: 2, Data: port},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2},
		})})
	}
	return c.Flush()
}

func concat(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}

func iif(name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)},
	}
}

func oif(name string) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)},
	}
}

func l4(proto uint8) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

func dport(p uint16) []expr.Any {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, p)
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b},
	}
}

func ctBits(key expr.CtKey, bits uint32) []expr.Any {
	mask := make([]byte, 4)
	binary.NativeEndian.PutUint32(mask, bits)
	return []expr.Any{
		&expr.Ct{Register: 1, Key: key},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
	}
}

func ctState(bits uint32) []expr.Any  { return ctBits(expr.CtKeySTATE, bits) }
func ctStatus(bits uint32) []expr.Any { return ctBits(expr.CtKeySTATUS, bits) }

func saddrIn(p netip.Prefix) []expr.Any { return addrIn(p, 12) }
func daddrIn(p netip.Prefix) []expr.Any { return addrIn(p, 16) }

// addrIn compares the address at offset in the IPv4 header.
func addrIn(p netip.Prefix, offset uint32) []expr.Any {
	mask := net.CIDRMask(p.Bits(), 32)
	addr := p.Addr().As4()
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]},
	}
}

func verdict(k expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: k}} }

// ensureLANAddresses sets the router's address and the service addresses.
func ensureLANAddresses(r rules) error {
	if err := ensureLANAddress(r.lan, r.lanAddr); err != nil {
		return err
	}
	for _, p := range r.extra {
		if err := ensureLANAddress(r.lan, p); err != nil {
			return err
		}
	}
	if err := leaveNetworks(r.lan, r.leave); err != nil {
		return err
	}
	if len(r.release) > 0 {
		return addresses.Ensure(addresses.Set{Card: r.lan, Release: r.release})
	}
	return nil
}

// leaveNetworks takes the addresses in the networks nets off the card.
func leaveNetworks(name string, nets []netip.Prefix) error {
	if len(nets) == 0 {
		return nil
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	list, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, a := range list {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || !slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(ip.Unmap()) }) {
			continue
		}
		if err := netlink.AddrDel(link, &a); err != nil {
			return err
		}
	}
	return nil
}

// ensureLANAddress sets the router's address on the LAN card and brings up the link.
func ensureLANAddress(name string, p netip.Prefix) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	a := p.Addr().As4()
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(a[:]), Mask: net.CIDRMask(p.Bits(), 32)}}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return err
	}
	return netlink.LinkSetUp(link)
}
