package ad

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

const base = "DC=corp,DC=exempel,DC=se"

type fake map[string][]*ldap.Entry // key: base + "|" + filter

func (f fake) SearchWithPaging(req *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	e, ok := f[req.BaseDN+"|"+req.Filter]
	if !ok {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, nil)
	}
	return &ldap.SearchResult{Entries: e}, nil
}

func entry(dn string, attrs map[string][]string) *ldap.Entry {
	e := ldap.NewEntry(dn, attrs)
	return e
}

func withRaw(e *ldap.Entry, name string, vals ...[]byte) *ldap.Entry {
	e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: name, ByteValues: vals})
	return e
}

// sid makes a domain SID with rid.
func sid(rid uint32) []byte {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, v := range []uint32{21, 1, 2, 3, rid} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return b
}

// rec builds a dnsRecord value.
func rec(typ uint16, ttl uint32, data []byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b, uint16(len(data)))
	binary.LittleEndian.PutUint16(b[2:], typ)
	b[4] = 5
	binary.BigEndian.PutUint32(b[12:], ttl)
	return append(b, data...)
}

func countNameBytes(name string) []byte {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	b := []byte{byte(len(name) + 1), byte(len(labels))}
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func TestExport(t *testing.T) {
	users := "(&(objectCategory=person)(objectClass=user))"
	zoneDN := "DC=corp.exempel.se,CN=MicrosoftDNS,DC=DomainDnsZones," + base
	msdcsDN := "DC=_msdcs.corp.exempel.se,CN=MicrosoftDNS,DC=DomainDnsZones," + base
	f := fake{
		"|(objectClass=*)": {entry("", map[string][]string{"defaultNamingContext": {base}, "rootDomainNamingContext": {base}})},
		base + "|" + users: {
			entry("CN=Anna Svensson,OU=Personal,"+base, map[string][]string{
				"sAMAccountName": {"Anna.Svensson"}, "givenName": {"Anna"}, "sn": {"Svensson"}, "mail": {"Anna@Exempel.se"},
				"proxyAddresses": {"SMTP:anna@exempel.se", "smtp:anna.s@exempel.se", "X500:/o=x"}, "userAccountControl": {"512"},
				"manager": {"CN=Bertil Åberg,OU=Personal," + base}, "lastLogonTimestamp": {"133500000000000000"},
			}),
			entry("CN=Bertil Åberg,OU=Personal,"+base, map[string][]string{
				"sAMAccountName": {"bertil"}, "displayName": {"Bertil Åberg"}, "userAccountControl": {"512"},
			}),
			entry("CN=Gammal,OU=Personal,"+base, map[string][]string{"sAMAccountName": {"gammal"}, "givenName": {"G"}, "sn": {"M"}, "userAccountControl": {"514"}}),
			entry("CN=krbtgt,CN=Users,"+base, map[string][]string{"sAMAccountName": {"krbtgt"}, "isCriticalSystemObject": {"TRUE"}}),
			entry("CN=svc-sql,OU=Tjanst,"+base, map[string][]string{"sAMAccountName": {"svc-sql"}, "servicePrincipalName": {"MSSQLSvc/sql01"}}),
		},
		base + "|(objectClass=group)": {
			withRaw(entry("CN=Domain Admins,CN=Users,"+base, map[string][]string{"sAMAccountName": {"Domain Admins"}, "groupType": {"-2147483646"},
				"isCriticalSystemObject": {"TRUE"}, "member": {"CN=Bertil Åberg,OU=Personal," + base}}), "objectSid", sid(512)),
			withRaw(entry("CN=Domain Users,CN=Users,"+base, map[string][]string{"sAMAccountName": {"Domain Users"}, "groupType": {"-2147483646"}}), "objectSid", sid(513)),
			withRaw(entry("CN=Ekonomi och Lön,OU=Grupper,"+base, map[string][]string{"sAMAccountName": {"Ekonomi och Lön"}, "groupType": {"-2147483646"},
				"member": {"CN=Anna Svensson,OU=Personal," + base, "CN=Chefer,OU=Grupper," + base}}), "objectSid", sid(1105)),
			withRaw(entry("CN=Chefer,OU=Grupper,"+base, map[string][]string{"sAMAccountName": {"Chefer"}, "groupType": {"2"},
				"member": {"CN=Bertil Åberg,OU=Personal," + base, "CN=Ekonomi och Lön,OU=Grupper," + base}}), "objectSid", sid(1106)),
		},
		base + "|(objectClass=computer)": {
			entry("CN=DC01,OU=Domain Controllers,"+base, map[string][]string{"name": {"DC01"}, "dNSHostName": {"DC01.corp.exempel.se"}, "operatingSystem": {"Windows Server 2022 Standard"}}),
			entry("CN=PC17,OU=Datorer,"+base, map[string][]string{"name": {"PC17"}, "operatingSystem": {"Windows 11 Pro"}}),
		},
		"CN=MicrosoftDNS,DC=DomainDnsZones," + base + "|(objectClass=dnsZone)": {
			entry(zoneDN, map[string][]string{"name": {"corp.exempel.se"}}),
			entry(msdcsDN, map[string][]string{"name": {"_msdcs.corp.exempel.se"}}),
			entry("DC=RootDNSServers,CN=MicrosoftDNS,DC=DomainDnsZones,"+base, map[string][]string{"name": {"RootDNSServers"}}),
		},
		zoneDN + "|(objectClass=dnsNode)": {
			withRaw(entry("DC=@,"+zoneDN, map[string][]string{"name": {"@"}}), "dnsRecord",
				rec(typeA, 600, []byte{10, 0, 0, 2}), rec(typeSOA, 3600, make([]byte, 20)), rec(typeNS, 3600, countNameBytes("dc01.corp.exempel.se."))),
			withRaw(entry("DC=intranat,"+zoneDN, map[string][]string{"name": {"intranat"}}), "dnsRecord", rec(typeA, 1200, []byte{10, 0, 0, 5})),
			withRaw(entry("DC=www,"+zoneDN, map[string][]string{"name": {"www"}}), "dnsRecord", rec(typeCNAME, 3600, countNameBytes("intranat.corp.exempel.se."))),
			withRaw(entry("DC=borta,"+zoneDN, map[string][]string{"name": {"borta"}, "dNSTombstoned": {"TRUE"}}), "dnsRecord", rec(typeZero, 0, make([]byte, 8))),
			withRaw(entry("DC=_ldap._tcp,"+zoneDN, map[string][]string{"name": {"_ldap._tcp"}}), "dnsRecord",
				rec(typeSRV, 600, append([]byte{0, 0, 0, 100, 1, 133}, countNameBytes("dc01.corp.exempel.se.")...))),
			withRaw(entry("DC=@mx,"+zoneDN, map[string][]string{"name": {"post"}}), "dnsRecord",
				rec(typeMX, 3600, append([]byte{0, 10}, countNameBytes("mail.exempel.se.")...)),
				rec(typeTXT, 3600, append([]byte{5}, "v=spf"...))),
		},
		msdcsDN + "|(objectClass=dnsNode)": {
			withRaw(entry("DC=gc,"+msdcsDN, map[string][]string{"name": {"gc"}}), "dnsRecord", rec(typeA, 600, []byte{10, 0, 0, 2})),
		},
	}
	b, err := Export(f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Suggestions.ADDomain != "corp.exempel.se" || b.Manifest.Suggestions.Domain != "exempel.se" {
		t.Fatalf("suggestions: %+v", b.Manifest.Suggestions)
	}
	byUID := map[string]int{}
	for i, u := range b.Users {
		byUID[u.UID] = i
	}
	anna := b.Users[byUID["anna.svensson"]]
	if anna.Mail != "anna@exempel.se" || anna.Manager != "bertil" || len(anna.Aliases) != 1 || anna.LastLogon == nil || anna.System || anna.Disabled {
		t.Fatalf("anna: %+v", anna)
	}
	if strings.Join(anna.Groups, ",") != "chefer,ekonomi-och-lon" { // the groups are nested in each other
		t.Fatalf("annas grupper: %v", anna.Groups)
	}
	bertil := b.Users[byUID["bertil"]]
	if bertil.GivenName != "Bertil" || bertil.Surname != "Åberg" || strings.Join(bertil.Groups, ",") != "admins,chefer,ekonomi-och-lon" {
		t.Fatalf("bertil: %+v", bertil)
	}
	if !b.Users[byUID["gammal"]].Disabled || !b.Users[byUID["krbtgt"]].System || !b.Users[byUID["svc-sql"]].System {
		t.Fatalf("users: %+v", b.Users)
	}
	groups := map[string]bool{}
	for _, g := range b.Groups {
		groups[g.Name] = g.System
	}
	if sys, ok := groups["admins"]; !ok || sys {
		t.Fatalf("Domain Admins should become admins: %v", groups)
	}
	if !groups["domain-users"] {
		t.Fatalf("Domain Users should be built-in: %v", groups)
	}
	if len(b.Computers) != 2 || !b.Computers[0].Server || b.Computers[0].DNSName != "dc01.corp.exempel.se" {
		t.Fatalf("datorer: %+v", b.Computers)
	}
	if len(b.DNS) != 2 {
		t.Fatalf("zoner: %+v", b.DNS)
	}
	z := b.DNS[0]
	if z.Name != "_msdcs.corp.exempel.se" || !z.Records[0].AD {
		t.Fatalf("_msdcs: %+v", z)
	}
	var own []string
	for _, r := range b.DNS[1].Records {
		if !r.AD {
			own = append(own, r.Name+" "+r.Type+" "+r.Value)
		}
	}
	want := "intranat A 10.0.0.5|post MX 10 mail.exempel.se.|post TXT \"v=spf\"|www CNAME intranat.corp.exempel.se."
	if strings.Join(own, "|") != want {
		t.Fatalf("egna poster:\n%s\nvill ha\n%s", strings.Join(own, "|"), want)
	}
	for _, r := range b.DNS[1].Records {
		if r.Type == "SRV" && r.Value != "0 100 389 dc01.corp.exempel.se." {
			t.Fatalf("SRV: %+v", r)
		}
	}
}

func TestHelpers(t *testing.T) {
	if DNSName("CN=x,DC=Corp,DC=Exempel,DC=se") != "corp.exempel.se" {
		t.Fatal("DNSName")
	}
	if sidRID(sid(512)) != 512 || sidRID(nil) != 0 {
		t.Fatal("sidRID")
	}
	if fileTime("0") != nil || fileTime("9223372036854775807") != nil {
		t.Fatal("fileTime")
	}
	if tm := fileTime("116444736000000000"); tm == nil || tm.Unix() != 0 {
		t.Fatal("fileTime 1970")
	}
	if _, err := ParseRecord([]byte{1, 2}); err == nil {
		t.Fatal("kort post")
	}
	r, err := ParseRecord(rec(typeAAAA, 60, []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}))
	if err != nil || r.Value != "2001:db8::1" || r.TTL != 60 {
		t.Fatalf("AAAA: %+v %v", r, err)
	}
}
