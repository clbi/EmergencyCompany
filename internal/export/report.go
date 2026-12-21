package export

import (
	"fmt"
	"sort"
	"strings"
)

// Report is a plain-text report on what the package contains and what must
// be collected by hand. It is in the package as rapport.txt and can be printed
// and kept together with the USB stick.
func Report(b *Bundle) string {
	var r strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&r, format+"\n", a...) }
	m := b.Manifest
	p("EmergencyCompany – export package")
	p("Created: %s", m.Created.Format("2006-01-02 15:04 MST"))
	if m.Tool != "" {
		p("Tool: ec-export %s", m.Tool)
	}
	p("Sources: %s", strings.Join(m.Sources, ", "))
	p("")
	p("The package contains personal data. Keep it encrypted and offline,")
	p("for example on a USB stick in a safe, and make a new export")
	p("every month or when many people have joined or left.")
	p("")

	p("SUGGESTED ANSWERS TO THE CONDUCTOR'S QUESTIONS")
	s := m.Suggestions
	row := func(label, v string) {
		if v == "" {
			v = "(unknown)"
		}
		p("  %-22s %s", label, v)
	}
	row("Company name:", s.Company)
	row("Company domain:", s.Domain)
	row("Client network:", s.Subnet)
	row("Old AD domain:", s.ADDomain)
	row("M365 tenant:", s.TenantDomain)
	p("")

	imp := ImportableUsers(b)
	var disabled, system, noName int
	for _, u := range b.Users {
		switch {
		case u.System:
			system++
		case u.Disabled:
			disabled++
		case u.GivenName == "" || u.Surname == "":
			noName++
		}
	}
	p("USERS")
	p("  %d users in total, %d are imported (anvandare.csv).", len(b.Users), len(imp))
	p("  %d disabled, %d built-in or service accounts, %d without first name or last name.", disabled, system, noName)
	if noName > 0 {
		p("  Without a name (add by hand if they are people):")
		for _, u := range b.Users {
			if !u.System && !u.Disabled && (u.GivenName == "" || u.Surname == "") {
				p("    %s %s", u.UID, u.DisplayName)
			}
		}
	}
	p("")

	groups := ImportableGroups(b)
	names := make([]string, 0, len(groups))
	for _, g := range b.Groups {
		if groups[g.Name] {
			names = append(names, fmt.Sprintf("%s (%d)", g.Name, len(g.Members)))
		}
	}
	p("GROUPS")
	p("  %d groups, %d are carried over to the new directory:", len(b.Groups), len(names))
	for _, line := range wrap(names, 70) {
		p("    %s", line)
	}
	p("")

	if len(b.Computers) > 0 {
		var servers []string
		os := map[string]int{}
		for _, c := range b.Computers {
			if c.Disabled {
				continue
			}
			if c.Server {
				servers = append(servers, c.Name)
			}
			os[c.OS]++
		}
		p("COMPUTERS")
		p("  %d computers and servers.", len(b.Computers))
		var keys []string
		for k := range os {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := k
			if name == "" {
				name = "(unknown operating system)"
			}
			p("    %4d  %s", os[k], name)
		}
		if len(servers) > 0 {
			p("  Servers (check which roles they had):")
			for _, line := range wrap(servers, 70) {
				p("    %s", line)
			}
		}
		p("")
	}

	if len(b.DNS) > 0 {
		p("DNS")
		for _, z := range b.DNS {
			n, ad := 0, 0
			for _, rec := range z.Records {
				if rec.AD {
					ad++
				} else {
					n++
				}
			}
			kind := ""
			if z.Reverse {
				kind = ", reverse zone"
			}
			p("  %-40s %4d records (+%d from AD itself)%s", z.Name, n, ad, kind)
		}
		p("")
	}

	if len(b.DHCP) > 0 {
		p("DHCP")
		for _, sc := range b.DHCP {
			state := "active"
			if !sc.Active {
				state = "inactive"
			}
			p("  %-18s %s–%s, %s, %d reserved addresses (%s)", sc.Subnet, sc.Start, sc.End, state, len(sc.Reservations), sc.Name)
		}
		p("")
	}

	if len(b.Domains) > 0 || len(b.Licenses) > 0 {
		p("MICROSOFT 365")
		for _, d := range b.Domains {
			v := "not verified"
			if d.Verified {
				v = "verified"
			}
			p("  domain %s (%s)", d.Name, v)
		}
		for _, l := range b.Licenses {
			p("  licence %s: %d of %d in use", l.SKU, l.Consumed, l.Enabled)
		}
		p("")
	}

	if len(m.Warnings) > 0 {
		p("WARNINGS")
		for _, w := range m.Warnings {
			p("  - %s", w)
		}
		p("")
	}

	if len(b.Documents) > 0 {
		p("DOCUMENTS (in the folder documents)")
		for _, d := range b.Documents {
			note := ""
			if d.Publish {
				note = ", for the intranet"
			}
			p("  %s: %s (%s%s)", KindOf(d.Kind).Title, d.Title, d.Name, note)
		}
		p("")
	}

	p("COLLECT BY HAND (not in the package)")
	for _, line := range Checklist(b.Documents) {
		p("  [ ] %s", line)
	}
	return r.String()
}

// manualChecklist is what is needed in a rebuild but that ec-export cannot
// take out automatically. A document of the kind ticks the item off. Sign-ins
// have no kind, since passwords do not belong in the package.
var manualChecklist = []struct{ kind, text string }{
	{"", "Sign-in to the domain registrar and the public DNS (for MX, SPF and M365 records)."},
	{"", "Sign-in as global administrator in M365 and a fallback sign-in whose MFA does not depend on the company's phones."},
	{"internet", "The internet provider's details: static IP addresses, gateway and support contact."},
	{"network", "The firewall's rules and port openings (which services must be reachable from outside)."},
	{"network", "Wi-Fi: network names (SSID) and which networks exist (guest, office)."},
	{"network", "VPN connections to suppliers and other offices."},
	{"systems", "Business-critical programs (ERP, payroll, CAD ...) with licence keys and the supplier's contact details."},
	{"printers", "Printers: model and location (the IP addresses are in the DHCP reservations)."},
	{"backups", "Where the backups are and how to read them back (file server, ERP)."},
	{"contacts", "Contact list: management, IT manager, insurance company, CERT-SE and police."},
}

// Checklist is what remains to collect by hand when the documents are included.
func Checklist(docs []Document) []string {
	have := map[string]bool{}
	for _, d := range docs {
		have[d.Kind] = true
	}
	var out []string
	for _, c := range manualChecklist {
		if c.kind == "" || !have[c.kind] {
			out = append(out, c.text)
		}
	}
	return out
}

func wrap(items []string, width int) []string {
	var lines []string
	cur := ""
	for _, it := range items {
		switch {
		case cur == "":
			cur = it
		case len(cur)+2+len(it) > width:
			lines = append(lines, cur+",")
			cur = it
		default:
			cur += ", " + it
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
