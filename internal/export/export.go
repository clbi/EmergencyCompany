// Package export is the export package: what is taken out of a company's existing,
// still healthy environment (Active Directory, Entra ID, DNS and DHCP) in advance, so that
// the conductor can rebuild the company quickly after an attack.
//
// The package is a zip file with one JSON file per kind of data, a CSV file with
// the users in the format the GUI's CSV import reads, and a report in
// plain text. It can be encrypted with a passphrase (see Encrypt).
//
// Passwords, password hashes, BitLocker keys and other secrets are
// never exported. The users get new passwords and passkeys in the new environment.
package export

import (
	"sort"
	"strings"
	"time"
)

// Format and Version are in the manifest so that the conductor recognises the package.
const (
	Format  = "emergencycompany-export"
	Version = 1
)

// Bundle is everything that was exported.
type Bundle struct {
	Manifest  Manifest    `json:"manifest"`
	Users     []User      `json:"users"`
	Groups    []Group     `json:"groups"`
	Computers []Computer  `json:"computers"`
	DNS       []DNSZone   `json:"dns"`
	DHCP      []DHCPScope `json:"dhcp"`
	// Domains are the domains in Entra ID (verified and not).
	Domains []Domain `json:"domains"`
	// Licenses are the licences in the M365 tenant.
	Licenses []License `json:"licenses"`
	// Foretaget is a foretaget.yaml (ADR 0022) that the conductor reads in as
	// the desired environment, for example from an earlier environment's environment repo.
	Foretaget string `json:"foretaget,omitempty"`
	// Documents are the crisis documents from the guide.
	Documents []Document `json:"documents,omitempty"`
}

// Manifest beskriver paketet.
type Manifest struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	// Tool is ec-export's version.
	Tool string `json:"tool,omitempty"`
	// Sources is what was exported, for example "ad:corp.exempel.se".
	Sources []string `json:"sources"`
	// Suggestions are suggested answers to the conductor's questions.
	Suggestions Suggestions `json:"suggestions"`
	// Warnings are things that could not be exported or need a human.
	Warnings []string `json:"warnings,omitempty"`
}

// Suggestions are suggested answers to the plan's first questions.
type Suggestions struct {
	// Company is the company's name (foretag.namn).
	Company string `json:"company,omitempty"`
	// Domain is the company's email domain (foretag.doman).
	Domain string `json:"domain,omitempty"`
	// Subnet is the client network (natverk.subnat), from DHCP.
	Subnet string `json:"subnet,omitempty"`
	// ADDomain is the old AD domain's DNS name, for example corp.exempel.se.
	ADDomain string `json:"adDomain,omitempty"`
	// TenantDomain is the M365 tenant's name, foretaget.onmicrosoft.com.
	TenantDomain string `json:"tenantDomain,omitempty"`
}

// User is a user.
type User struct {
	// UID is the user name in the new directory (lower case, a–z, 0–9, ._-).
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
	// Manager is the manager's UID.
	Manager  string   `json:"manager,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	// System marks built-in accounts and service accounts that should not become
	// people in the new directory.
	System bool `json:"system,omitempty"`
	// LastLogon is the latest sign-in, if the source knows it.
	LastLogon *time.Time `json:"lastLogon,omitempty"`
	// Sources is where the user exists: "ad", "entra".
	Sources []string `json:"sources"`
	// SourceIDs are the user's IDs in the sources (DN in AD, object ID in Entra).
	SourceIDs map[string]string `json:"sourceIds,omitempty"`
}

// Group is a group.
type Group struct {
	// Name is the group name in the new directory (lower case, a–z, 0–9, ._-).
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Description string `json:"description,omitempty"`
	Mail        string `json:"mail,omitempty"`
	// Kind is "security", "distribution", "m365" or "team".
	Kind string `json:"kind,omitempty"`
	// Members are the members' UIDs. Groups in groups are resolved.
	Members []string `json:"members"`
	// System markerar inbyggda grupper (Domain Users, Account Operators ...).
	System  bool     `json:"system,omitempty"`
	Sources []string `json:"sources"`
}

// Computer is a computer or server in AD or Entra.
type Computer struct {
	Name      string     `json:"name"`
	DNSName   string     `json:"dnsName,omitempty"`
	OS        string     `json:"os,omitempty"`
	OSVersion string     `json:"osVersion,omitempty"`
	Server    bool       `json:"server,omitempty"`
	Disabled  bool       `json:"disabled,omitempty"`
	LastLogon *time.Time `json:"lastLogon,omitempty"`
	// Join is "ad", "entra" or "hybrid".
	Join    string   `json:"join,omitempty"`
	OU      string   `json:"ou,omitempty"`
	Sources []string `json:"sources"`
}

// DNSZone is a zone with records.
type DNSZone struct {
	Name string `json:"name"`
	// Source is "ad" (AD-integrated) or "axfr:server".
	Source  string      `json:"source"`
	Reverse bool        `json:"reverse,omitempty"`
	Records []DNSRecord `json:"records"`
}

// DNSRecord is a record, in the same form as the DNS service's configuration: Name
// relative to the zone ("@" for the apex) and Value as in a zone file.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
	// AD marks records that Active Directory creates itself (domain controllers,
	// _ldap, _kerberos, _msdcs ...). They are not needed in the new environment.
	AD bool `json:"ad,omitempty"`
}

// DHCPScope is a DHCP range.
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
	// Reservations are fixed addresses, for example printers.
	Reservations []DHCPReservation `json:"reservations,omitempty"`
}

// IPRange is an address range.
type IPRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// DHCPReservation is a fixed address for a MAC address.
type DHCPReservation struct {
	Name        string `json:"name"`
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Description string `json:"description,omitempty"`
}

// Domain is a domain in Entra ID.
type Domain struct {
	Name     string   `json:"name"`
	Verified bool     `json:"verified"`
	Default  bool     `json:"default,omitempty"`
	Services []string `json:"services,omitempty"`
}

// License is a licence type in the tenant.
type License struct {
	SKU      string `json:"sku"`
	Enabled  int    `json:"enabled"`
	Consumed int    `json:"consumed"`
}

// New gives an empty package.
func New(tool string) *Bundle {
	return &Bundle{Manifest: Manifest{Format: Format, Version: Version, Created: time.Now().UTC(), Tool: tool}}
}

// Warn adds a warning to the manifest.
func (b *Bundle) Warn(msg string) { b.Manifest.Warnings = append(b.Manifest.Warnings, msg) }

// Merge adds another export (for example Entra ID after AD). Users
// and groups with the same name are merged; empty fields are filled in from the other.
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
	b.Documents = append(b.Documents, o.Documents...)
	b.Normalize()
}

// Normalize sorts everything and fills the groups' members into the users'
// group fields and vice versa, so that both match.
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

// Update fills in what was not collected this time from an earlier package:
// the documents, foretaget.yaml, and each of the directory, DHCP and other DNS
// servers that has no new data. Users who have left must not come back, so the
// earlier directory is only used when neither AD nor Entra ID was read.
func (b *Bundle) Update(prev *Bundle) {
	has := func(m Manifest, kind string) bool {
		for _, s := range m.Sources {
			if strings.HasPrefix(s, kind+":") {
				return true
			}
		}
		return false
	}
	date := prev.Manifest.Created.Format("2006-01-02")
	ad, entra := has(b.Manifest, "ad"), has(b.Manifest, "entra")
	keep := map[string]bool{"ad": !ad && !entra, "entra": !ad && !entra, "dhcp": len(b.DHCP) == 0}
	if keep["ad"] {
		b.Users, b.Groups, b.Computers = prev.Users, prev.Groups, prev.Computers
		b.Domains, b.Licenses = prev.Domains, prev.Licenses
		if len(b.Users) > 0 {
			b.Warn("The users and groups come from the package made on " + date + " and were not read again.")
		}
	} else {
		for kind, name := range map[string]string{"ad": "Active Directory", "entra": "Entra ID"} {
			if has(prev.Manifest, kind) && !has(b.Manifest, kind) {
				b.Warn("The package made on " + date + " also had data from " + name + ". It was not read this time and is not included.")
			}
		}
	}
	if keep["dhcp"] {
		b.DHCP = prev.DHCP
	}
	zones := map[string]bool{}
	for _, z := range b.DNS {
		zones[z.Name] = true
	}
	for _, z := range prev.DNS {
		if !zones[z.Name] && (z.Source != "ad" || keep["ad"]) {
			b.DNS = append(b.DNS, z)
			keep[z.Source] = true
		}
	}
	for _, s := range prev.Manifest.Sources {
		kind, _, _ := strings.Cut(s, ":")
		if keep[kind] || keep[s] {
			b.Manifest.Sources = union(b.Manifest.Sources, []string{s})
		}
	}
	s, ps := &b.Manifest.Suggestions, prev.Manifest.Suggestions
	fill(&s.Company, ps.Company)
	fill(&s.Domain, ps.Domain)
	fill(&s.Subnet, ps.Subnet)
	fill(&s.ADDomain, ps.ADDomain)
	fill(&s.TenantDomain, ps.TenantDomain)
	fill(&b.Foretaget, prev.Foretaget)
	b.Documents = append(b.Documents, prev.Documents...)
}
