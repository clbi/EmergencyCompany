// Package export är exportpaketet: det som tas ut ur ett företags befintliga,
// ännu friska miljö (Active Directory, Entra ID, DNS och DHCP) i förväg, så att
// dirigenten kan bygga upp företaget snabbt efter en attack.
//
// Paketet är en zip-fil med en JSON-fil per sorts uppgift, en CSV-fil med
// användarna i det format som GUI:ts CSV-import läser, och en rapport i
// klartext. Det kan krypteras med en lösenfras (se Encrypt).
//
// Lösenord, lösenordshashar, BitLocker-nycklar och andra hemligheter tas
// aldrig med. Användarna får nya lösenord och passkeys i den nya miljön.
package export

import (
	"sort"
	"strings"
	"time"
)

// Format och Version står i manifestet så att dirigenten känner igen paketet.
const (
	Format  = "emergencycompany-export"
	Version = 1
)

// Bundle är allt som exporterats.
type Bundle struct {
	Manifest  Manifest    `json:"manifest"`
	Users     []User      `json:"users"`
	Groups    []Group     `json:"groups"`
	Computers []Computer  `json:"computers"`
	DNS       []DNSZone   `json:"dns"`
	DHCP      []DHCPScope `json:"dhcp"`
	// Domains är domänerna i Entra ID (verifierade och inte).
	Domains []Domain `json:"domains"`
	// Licenses är licenserna i M365-tenanten.
	Licenses []License `json:"licenses"`
	// Foretaget är en foretaget.yaml (ADR 0022) som dirigenten läser in som
	// den önskade miljön, till exempel ur en tidigare miljös miljörepo.
	Foretaget string `json:"foretaget,omitempty"`
}

// Manifest beskriver paketet.
type Manifest struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	// Tool är ec-exports version.
	Tool string `json:"tool,omitempty"`
	// Sources är det som exporterats, till exempel "ad:corp.exempel.se".
	Sources []string `json:"sources"`
	// Suggestions är förslag på svar till dirigentens frågor.
	Suggestions Suggestions `json:"suggestions"`
	// Warnings är sådant som inte kunde exporteras eller behöver en människa.
	Warnings []string `json:"warnings,omitempty"`
}

// Suggestions är förslag på svar till planens första frågor.
type Suggestions struct {
	// Company är företagets namn (foretag.namn).
	Company string `json:"company,omitempty"`
	// Domain är företagets e-postdomän (foretag.doman).
	Domain string `json:"domain,omitempty"`
	// Subnet är klientnätet (natverk.subnat), från DHCP.
	Subnet string `json:"subnet,omitempty"`
	// ADDomain är den gamla AD-domänens DNS-namn, till exempel corp.exempel.se.
	ADDomain string `json:"adDomain,omitempty"`
	// TenantDomain är M365-tenantens namn, foretaget.onmicrosoft.com.
	TenantDomain string `json:"tenantDomain,omitempty"`
}

// User är en användare.
type User struct {
	// UID är användarnamnet i den nya katalogen (gemener, a–z, 0–9, ._-).
	UID         string   `json:"uid"`
	GivenName   string   `json:"givenName,omitempty"`
	Surname     string   `json:"surname,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Mail        string   `json:"mail,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	UPN         string   `json:"upn,omitempty"`
	Title       string   `json:"title,omitempty"`
	Department  string   `json:"department,omitempty"`
	Company     string   `json:"company,omitempty"`
	Office      string   `json:"office,omitempty"`
	Phone       string   `json:"phone,omitempty"`
	Mobile      string   `json:"mobile,omitempty"`
	EmployeeID  string   `json:"employeeId,omitempty"`
	// Manager är chefens UID.
	Manager  string   `json:"manager,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	// System markerar inbyggda konton och tjänstekonton som inte ska bli
	// personer i den nya katalogen.
	System bool `json:"system,omitempty"`
	// LastLogon är senaste inloggningen, om källan vet det.
	LastLogon *time.Time `json:"lastLogon,omitempty"`
	// Sources är var användaren finns: "ad", "entra".
	Sources []string `json:"sources"`
	// SourceIDs är användarens ID i källorna (DN i AD, objekt-ID i Entra).
	SourceIDs map[string]string `json:"sourceIds,omitempty"`
}

// Group är en grupp.
type Group struct {
	// Name är gruppnamnet i den nya katalogen (gemener, a–z, 0–9, ._-).
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Description string `json:"description,omitempty"`
	Mail        string `json:"mail,omitempty"`
	// Kind är "security", "distribution", "m365" eller "team".
	Kind string `json:"kind,omitempty"`
	// Members är medlemmarnas UID. Grupper i grupper är upplösta.
	Members []string `json:"members"`
	// System markerar inbyggda grupper (Domain Users, Account Operators ...).
	System  bool     `json:"system,omitempty"`
	Sources []string `json:"sources"`
}

// Computer är en dator eller server i AD eller Entra.
type Computer struct {
	Name      string     `json:"name"`
	DNSName   string     `json:"dnsName,omitempty"`
	OS        string     `json:"os,omitempty"`
	OSVersion string     `json:"osVersion,omitempty"`
	Server    bool       `json:"server,omitempty"`
	Disabled  bool       `json:"disabled,omitempty"`
	LastLogon *time.Time `json:"lastLogon,omitempty"`
	// Join är "ad", "entra" eller "hybrid".
	Join    string   `json:"join,omitempty"`
	OU      string   `json:"ou,omitempty"`
	Sources []string `json:"sources"`
}

// DNSZone är en zon med poster.
type DNSZone struct {
	Name string `json:"name"`
	// Source är "ad" (AD-integrerad) eller "axfr:server".
	Source  string      `json:"source"`
	Reverse bool        `json:"reverse,omitempty"`
	Records []DNSRecord `json:"records"`
}

// DNSRecord är en post, i samma form som DNS-tjänstens konfiguration: Name
// relativt zonen ("@" för toppen) och Value som i en zonfil.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
	// AD markerar poster som Active Directory själv skapar (domänkontrollanter,
	// _ldap, _kerberos, _msdcs ...). De behövs inte i den nya miljön.
	AD bool `json:"ad,omitempty"`
}

// DHCPScope är ett DHCP-intervall.
type DHCPScope struct {
	Name       string            `json:"name"`
	Subnet     string            `json:"subnet"` // 10.0.0.0/24
	Start      string            `json:"start"`
	End        string            `json:"end"`
	Router     []string          `json:"router,omitempty"`
	DNS        []string          `json:"dns,omitempty"`
	DomainName string            `json:"domainName,omitempty"`
	Lease      string            `json:"lease,omitempty"`
	Active     bool              `json:"active"`
	Exclusions []IPRange         `json:"exclusions,omitempty"`
	Options    map[string]string `json:"options,omitempty"`
	// Reservations är fasta adresser, till exempel skrivare.
	Reservations []DHCPReservation `json:"reservations,omitempty"`
}

// IPRange är ett adressintervall.
type IPRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// DHCPReservation är en fast adress för en MAC-adress.
type DHCPReservation struct {
	Name        string `json:"name"`
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Description string `json:"description,omitempty"`
}

// Domain är en domän i Entra ID.
type Domain struct {
	Name     string   `json:"name"`
	Verified bool     `json:"verified"`
	Default  bool     `json:"default,omitempty"`
	Services []string `json:"services,omitempty"`
}

// License är en licenstyp i tenanten.
type License struct {
	SKU      string `json:"sku"`
	Enabled  int    `json:"enabled"`
	Consumed int    `json:"consumed"`
}

// New ger ett tomt paket.
func New(tool string) *Bundle {
	return &Bundle{Manifest: Manifest{Format: Format, Version: Version, Created: time.Now().UTC(), Tool: tool}}
}

// Warn lägger till en varning i manifestet.
func (b *Bundle) Warn(msg string) { b.Manifest.Warnings = append(b.Manifest.Warnings, msg) }

// Merge lägger in en annan export (till exempel Entra ID efter AD). Användare
// och grupper med samma namn slås ihop; tomma fält fylls i från den andra.
func (b *Bundle) Merge(o *Bundle) {
	b.Manifest.Sources = append(b.Manifest.Sources, o.Manifest.Sources...)
	b.Manifest.Warnings = append(b.Manifest.Warnings, o.Manifest.Warnings...)
	s, os := &b.Manifest.Suggestions, o.Manifest.Suggestions
	fill(&s.Company, os.Company)
	fill(&s.Domain, os.Domain)
	fill(&s.Subnet, os.Subnet)
	fill(&s.ADDomain, os.ADDomain)
	fill(&s.TenantDomain, os.TenantDomain)

	users := map[string]int{}
	for i, u := range b.Users {
		users[u.UID] = i
	}
	for _, u := range o.Users {
		i, ok := users[u.UID]
		if !ok {
			users[u.UID] = len(b.Users)
			b.Users = append(b.Users, u)
			continue
		}
		m := &b.Users[i]
		fill(&m.GivenName, u.GivenName)
		fill(&m.Surname, u.Surname)
		fill(&m.DisplayName, u.DisplayName)
		fill(&m.Mail, u.Mail)
		fill(&m.UPN, u.UPN)
		fill(&m.Title, u.Title)
		fill(&m.Department, u.Department)
		fill(&m.Company, u.Company)
		fill(&m.Office, u.Office)
		fill(&m.Phone, u.Phone)
		fill(&m.Mobile, u.Mobile)
		fill(&m.EmployeeID, u.EmployeeID)
		fill(&m.Manager, u.Manager)
		m.Aliases = union(m.Aliases, u.Aliases)
		m.Groups = union(m.Groups, u.Groups)
		m.Sources = union(m.Sources, u.Sources)
		m.System = m.System && u.System
		if m.SourceIDs == nil {
			m.SourceIDs = map[string]string{}
		}
		for k, v := range u.SourceIDs {
			m.SourceIDs[k] = v
		}
		if u.LastLogon != nil && (m.LastLogon == nil || u.LastLogon.After(*m.LastLogon)) {
			m.LastLogon = u.LastLogon
		}
	}

	groups := map[string]int{}
	for i, g := range b.Groups {
		groups[g.Name] = i
	}
	for _, g := range o.Groups {
		i, ok := groups[g.Name]
		if !ok {
			groups[g.Name] = len(b.Groups)
			b.Groups = append(b.Groups, g)
			continue
		}
		m := &b.Groups[i]
		fill(&m.Description, g.Description)
		fill(&m.Mail, g.Mail)
		m.Members = union(m.Members, g.Members)
		m.Sources = union(m.Sources, g.Sources)
		m.System = m.System && g.System
	}

	computers := map[string]int{}
	for i, c := range b.Computers {
		computers[strings.ToLower(c.Name)] = i
	}
	for _, c := range o.Computers {
		i, ok := computers[strings.ToLower(c.Name)]
		if !ok {
			computers[strings.ToLower(c.Name)] = len(b.Computers)
			b.Computers = append(b.Computers, c)
			continue
		}
		m := &b.Computers[i]
		fill(&m.OS, c.OS)
		fill(&m.OSVersion, c.OSVersion)
		fill(&m.DNSName, c.DNSName)
		if m.Join != c.Join && c.Join != "" {
			m.Join = "hybrid"
		}
		m.Sources = union(m.Sources, c.Sources)
	}

	b.DNS = append(b.DNS, o.DNS...)
	b.DHCP = append(b.DHCP, o.DHCP...)
	b.Domains = append(b.Domains, o.Domains...)
	b.Licenses = append(b.Licenses, o.Licenses...)
	b.Normalize()
}

// Normalize sorterar allt och fyller gruppernas medlemmar i användarnas
// gruppfält och tvärtom, så att båda stämmer.
func (b *Bundle) Normalize() {
	byUID := map[string]*User{}
	for i := range b.Users {
		byUID[b.Users[i].UID] = &b.Users[i]
	}
	for i := range b.Groups {
		g := &b.Groups[i]
		for _, m := range g.Members {
			if u := byUID[m]; u != nil {
				u.Groups = union(u.Groups, []string{g.Name})
			}
		}
	}
	byName := map[string]*Group{}
	for i := range b.Groups {
		byName[b.Groups[i].Name] = &b.Groups[i]
	}
	for _, u := range b.Users {
		for _, gn := range u.Groups {
			if g := byName[gn]; g != nil {
				g.Members = union(g.Members, []string{u.UID})
			}
		}
	}
	sort.Slice(b.Users, func(i, j int) bool { return b.Users[i].UID < b.Users[j].UID })
	sort.Slice(b.Groups, func(i, j int) bool { return b.Groups[i].Name < b.Groups[j].Name })
	sort.Slice(b.Computers, func(i, j int) bool {
		return strings.ToLower(b.Computers[i].Name) < strings.ToLower(b.Computers[j].Name)
	})
	sort.Slice(b.DNS, func(i, j int) bool { return b.DNS[i].Name < b.DNS[j].Name })
	for i := range b.Users {
		sort.Strings(b.Users[i].Groups)
	}
	for i := range b.Groups {
		sort.Strings(b.Groups[i].Members)
	}
}

func fill(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, l := range [][]string{a, b} {
		for _, x := range l {
			if x != "" && !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	sort.Strings(out)
	return out
}
