// Package network takes DHCP ranges out of the Windows DHCP server's export and
// DNS zones with zone transfers (AXFR) from DNS servers outside AD.
package network

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/export"
)

type xmlOption struct {
	ID     int      `xml:"OptionId"`
	Values []string `xml:"Value"`
}

type xmlRange struct {
	Start string `xml:"StartRange"`
	End   string `xml:"EndRange"`
}

type xmlScope struct {
	ScopeID    string      `xml:"ScopeId"`
	Name       string      `xml:"Name"`
	Mask       string      `xml:"SubnetMask"`
	Start      string      `xml:"StartRange"`
	End        string      `xml:"EndRange"`
	Lease      string      `xml:"LeaseDuration"`
	State      string      `xml:"State"`
	Exclusions []xmlRange  `xml:"ExclusionRanges>IPRange"`
	Options    []xmlOption `xml:"OptionValues>OptionValue"`
	Reserv     []struct {
		Name        string `xml:"Name"`
		IP          string `xml:"IPAddress"`
		ClientID    string `xml:"ClientId"`
		Description string `xml:"Description"`
	} `xml:"Reservations>Reservation"`
}

type xmlServer struct {
	XMLName xml.Name    `xml:"DHCPServer"`
	Options []xmlOption `xml:"IPv4>OptionValues>OptionValue"`
	Scopes  []xmlScope  `xml:"IPv4>Scopes>Scope"`
}

// ParseWindowsDHCP reads the file that the PowerShell command
// Export-DhcpServer -File dhcp.xml writes.
func ParseWindowsDHCP(r io.Reader) ([]export.DHCPScope, error) {
	var s xmlServer
	if err := xml.NewDecoder(io.LimitReader(r, 100<<20)).Decode(&s); err != nil {
		return nil, fmt.Errorf("read the DHCP export: %w", err)
	}
	if s.XMLName.Local != "DHCPServer" {
		return nil, errors.New("the file is not an export from Windows DHCP (Export-DhcpServer)")
	}
	server := map[int][]string{}
	for _, o := range s.Options {
		server[o.ID] = o.Values
	}
	var out []export.DHCPScope
	for _, x := range s.Scopes {
		ip, err := netip.ParseAddr(x.ScopeID)
		if err != nil {
			return nil, fmt.Errorf("the DHCP range %q has an invalid ScopeId %q", x.Name, x.ScopeID)
		}
		mask := net.IPMask(net.ParseIP(x.Mask).To4())
		bits, total := mask.Size()
		if total != 32 {
			return nil, fmt.Errorf("the DHCP range %q has an invalid netmask %q", x.Name, x.Mask)
		}
		opts := map[int][]string{}
		for k, v := range server {
			opts[k] = v
		}
		for _, o := range x.Options {
			opts[o.ID] = o.Values
		}
		sc := export.DHCPScope{
			Name:       x.Name,
			Subnet:     netip.PrefixFrom(ip, bits).Masked().String(),
			Start:      x.Start,
			End:        x.End,
			Router:     opts[3],
			DNS:        opts[6],
			Lease:      leaseDuration(x.Lease),
			Active:     x.State == "" || strings.EqualFold(x.State, "Active"),
			Options:    map[string]string{},
			Exclusions: []export.IPRange{},
		}
		if v := opts[15]; len(v) > 0 {
			sc.DomainName = v[0]
		}
		for k, v := range opts {
			switch k {
			case 3, 6, 15, 51:
				continue
			}
			sc.Options[strconv.Itoa(k)] = strings.Join(v, ",")
		}
		for _, e := range x.Exclusions {
			sc.Exclusions = append(sc.Exclusions, export.IPRange{Start: e.Start, End: e.End})
		}
		for _, r := range x.Reserv {
			sc.Reservations = append(sc.Reservations, export.DHCPReservation{
				Name: r.Name, IP: r.IP, MAC: normalizeMAC(r.ClientID), Description: r.Description,
			})
		}
		out = append(out, sc)
	}
	return out, nil
}

// SuggestSubnet chooses the client network: the largest active range.
func SuggestSubnet(scopes []export.DHCPScope) string {
	best, size := "", -1
	for _, s := range scopes {
		if !s.Active {
			continue
		}
		p, err := netip.ParsePrefix(s.Subnet)
		if err != nil {
			continue
		}
		start, err1 := netip.ParseAddr(s.Start)
		end, err2 := netip.ParseAddr(s.End)
		n := 0
		if err1 == nil && err2 == nil && start.Is4() && end.Is4() {
			a, b := start.As4(), end.As4()
			n = int(uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3])) - int(uint32(a[0])<<24|uint32(a[1])<<16|uint32(a[2])<<8|uint32(a[3]))
		}
		if n > size {
			best, size = p.String(), n
		}
	}
	return best
}

// leaseDuration turns Windows' "8.00:00:00" (days.hours:minutes:seconds) into
// a Go duration, for example "192h0m0s".
func leaseDuration(s string) string {
	days := 0
	rest := s
	if d, r, ok := strings.Cut(s, "."); ok && !strings.Contains(d, ":") {
		days, _ = strconv.Atoi(d)
		rest = r
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return s
	}
	h, _ := strconv.Atoi(parts[0])
	m, _ := strconv.Atoi(parts[1])
	sec, _ := strconv.Atoi(strings.SplitN(parts[2], ".", 2)[0])
	return (time.Duration(days)*24*time.Hour + time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(sec)*time.Second).String()
}

// normalizeMAC turns 00-11-22-aa-bb-cc into 00:11:22:aa:bb:cc.
func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if hw, err := net.ParseMAC(strings.ReplaceAll(s, "-", ":")); err == nil {
		return hw.String()
	}
	return s
}

// AXFR fetches a zone with a zone transfer from server (host or host:port).
func AXFR(zone, server string) (export.DNSZone, error) {
	zone = mdns.Fqdn(strings.ToLower(zone))
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	m := new(mdns.Msg)
	m.SetAxfr(zone)
	t := &mdns.Transfer{DialTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	env, err := t.In(m, server)
	if err != nil {
		return export.DNSZone{}, fmt.Errorf("zone transfer of %s from %s: %w", zone, server, err)
	}
	name := strings.TrimSuffix(zone, ".")
	z := export.DNSZone{Name: name, Source: "axfr:" + server, Reverse: strings.HasSuffix(name, ".arpa")}
	for e := range env {
		if e.Error != nil {
			return export.DNSZone{}, fmt.Errorf("zone transfer of %s from %s: %w (does the server allow transfers to this computer?)", zone, server, e.Error)
		}
		for _, rr := range e.RR {
			h := rr.Header()
			if h.Rrtype == mdns.TypeSOA {
				continue
			}
			owner := strings.ToLower(h.Name)
			rel := "@"
			if owner != zone {
				rel = strings.TrimSuffix(owner, "."+zone)
			}
			typ := mdns.TypeToString[h.Rrtype]
			value := strings.TrimPrefix(rr.String(), h.String())
			rec := export.DNSRecord{Name: rel, Type: typ, Value: value, TTL: h.Ttl}
			rec.AD = rel == "@" && typ == "NS" || strings.HasPrefix(rel, "_msdcs") || strings.HasPrefix(rel, "_ldap.") || strings.HasPrefix(rel, "_kerberos.") || strings.HasPrefix(rel, "_kpasswd.") || strings.HasPrefix(rel, "_gc.")
			z.Records = append(z.Records, rec)
		}
	}
	sort.SliceStable(z.Records, func(i, j int) bool { return z.Records[i].Name < z.Records[j].Name })
	return z, nil
}
