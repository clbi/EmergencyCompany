package ad

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/clbi/emergencycompany/internal/export"
)

// dnsZones läser AD-integrerade zoner ur programpartitionerna och den gamla
// platsen under CN=System.
func dnsZones(s Searcher, base, root, adDomain string) ([]export.DNSZone, []string) {
	containers := []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + base,
		"CN=MicrosoftDNS,DC=ForestDnsZones," + root,
		"CN=MicrosoftDNS,CN=System," + base,
	}
	var zones []export.DNSZone
	var warnings []string
	seen := map[string]bool{}
	found := false
	for _, c := range containers {
		entries, err := search(s, c, ldap.ScopeSingleLevel, "(objectClass=dnsZone)", "name")
		if err != nil {
			continue // partitionen finns inte eller kan inte läsas
		}
		found = true
		for _, ze := range entries {
			name := strings.ToLower(ze.GetAttributeValue("name"))
			if name == "" || name == "rootdnsservers" || strings.HasPrefix(name, "..") || seen[name] {
				continue
			}
			seen[name] = true
			nodes, err := search(s, ze.DN, ldap.ScopeSingleLevel, "(objectClass=dnsNode)", "name", "dnsRecord", "dNSTombstoned")
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("DNS-zonen %s kunde inte läsas: %v", name, err))
				continue
			}
			z := export.DNSZone{Name: name, Source: "ad", Reverse: strings.HasSuffix(name, ".arpa")}
			for _, n := range nodes {
				if strings.EqualFold(n.GetAttributeValue("dNSTombstoned"), "TRUE") {
					continue
				}
				owner := n.GetAttributeValue("name")
				for _, raw := range n.GetRawAttributeValues("dnsRecord") {
					rec, err := ParseRecord(raw)
					if errors.Is(err, errSkip) {
						continue
					}
					if err != nil {
						warnings = append(warnings, fmt.Sprintf("DNS-posten %s i %s kunde inte läsas: %v", owner, name, err))
						continue
					}
					rec.Name = owner
					rec.AD = isADRecord(name, adDomain, rec)
					z.Records = append(z.Records, rec)
				}
			}
			sort.SliceStable(z.Records, func(i, j int) bool {
				if z.Records[i].Name != z.Records[j].Name {
					return z.Records[i].Name < z.Records[j].Name
				}
				return z.Records[i].Type < z.Records[j].Type
			})
			zones = append(zones, z)
		}
	}
	if !found {
		warnings = append(warnings, "inga AD-integrerade DNS-zoner hittades; använd -dns-axfr om DNS ligger på en annan server")
	}
	return zones, warnings
}

// isADRecord säger om posten är en som Active Directory själv registrerar.
func isADRecord(zone, adDomain string, r export.DNSRecord) bool {
	n := strings.ToLower(r.Name)
	switch {
	case strings.HasPrefix(zone, "_msdcs."):
		return true
	case strings.HasPrefix(n, "_"), strings.Contains(n, "._"):
		return true
	case n == "domaindnszones" || n == "forestdnszones" || strings.HasSuffix(n, ".domaindnszones") || strings.HasSuffix(n, ".forestdnszones"):
		return true
	case n == "@" && (r.Type == "NS" || r.Type == "SOA"):
		return true
	case n == "@" && zone == adDomain && (r.Type == "A" || r.Type == "AAAA"):
		return true // domänkontrollanternas adresser
	}
	return false
}

var errSkip = errors.New("hoppa över")

// Posttyperna i dnsRecord (MS-DNSP 2.2.2.1.1).
const (
	typeZero  = 0
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
)

// ParseRecord tolkar ett värde i attributet dnsRecord (MS-DNSP 2.3.2.2).
// Name fylls i av den som anropar.
func ParseRecord(raw []byte) (export.DNSRecord, error) {
	if len(raw) < 24 {
		return export.DNSRecord{}, errors.New("för kort")
	}
	dataLen := int(binary.LittleEndian.Uint16(raw[0:]))
	typ := binary.LittleEndian.Uint16(raw[2:])
	ttl := binary.BigEndian.Uint32(raw[12:])
	data := raw[24:]
	if len(data) < dataLen {
		return export.DNSRecord{}, errors.New("datat är kortare än angivet")
	}
	data = data[:dataLen]
	r := export.DNSRecord{TTL: ttl}
	var err error
	switch typ {
	case typeZero, typeSOA:
		return r, errSkip
	case typeA:
		if len(data) != 4 {
			return r, errors.New("en A-post har fel längd")
		}
		r.Type, r.Value = "A", netip.AddrFrom4([4]byte(data)).String()
	case typeAAAA:
		if len(data) != 16 {
			return r, errors.New("AAAA-post med fel längd")
		}
		r.Type, r.Value = "AAAA", netip.AddrFrom16([16]byte(data)).String()
	case typeNS, typeCNAME, typePTR:
		r.Type = map[uint16]string{typeNS: "NS", typeCNAME: "CNAME", typePTR: "PTR"}[typ]
		r.Value, err = countName(data)
	case typeMX:
		if len(data) < 3 {
			return r, errors.New("MX-post för kort")
		}
		var host string
		host, err = countName(data[2:])
		r.Type, r.Value = "MX", strconv.Itoa(int(binary.BigEndian.Uint16(data)))+" "+host
	case typeSRV:
		if len(data) < 7 {
			return r, errors.New("SRV-post för kort")
		}
		var host string
		host, err = countName(data[6:])
		r.Type = "SRV"
		r.Value = fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(data), binary.BigEndian.Uint16(data[2:]), binary.BigEndian.Uint16(data[4:]), host)
	case typeTXT:
		var parts []string
		for len(data) > 0 {
			n := int(data[0])
			if len(data) < 1+n {
				return r, errors.New("TXT-post för kort")
			}
			parts = append(parts, strconv.Quote(string(data[1:1+n])))
			data = data[1+n:]
		}
		r.Type, r.Value = "TXT", strings.Join(parts, " ")
	default:
		return r, fmt.Errorf("posttypen %d stöds inte", typ)
	}
	return r, err
}

// countName tolkar DNS_COUNT_NAME: total längd, antal etiketter och sedan
// etiketterna med längdbyte. Ger ett fullständigt namn med avslutande punkt.
func countName(b []byte) (string, error) {
	if len(b) < 2 {
		return "", errors.New("namnet är för kort")
	}
	labels := int(b[1])
	p := b[2:]
	var out []string
	for i := 0; i < labels; i++ {
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return "", errors.New("namnet är trasigt")
		}
		out = append(out, string(p[1:1+int(p[0])]))
		p = p[1+int(p[0]):]
	}
	return strings.ToLower(strings.Join(out, ".")) + ".", nil
}
