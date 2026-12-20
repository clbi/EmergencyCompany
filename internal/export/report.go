package export

import (
	"fmt"
	"sort"
	"strings"
)

// Report är en rapport i klartext om vad paketet innehåller och vad som måste
// samlas in för hand. Den ligger i paketet som rapport.txt och kan skrivas ut
// och förvaras tillsammans med USB-minnet.
func Report(b *Bundle) string {
	var r strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&r, format+"\n", a...) }
	m := b.Manifest
	p("EmergencyCompany – exportpaket")
	p("Skapat: %s", m.Created.Format("2006-01-02 15:04 MST"))
	if m.Tool != "" {
		p("Verktyg: ec-export %s", m.Tool)
	}
	p("Källor: %s", strings.Join(m.Sources, ", "))
	p("")
	p("Paketet innehåller personuppgifter. Förvara det krypterat och offline,")
	p("till exempel på ett USB-minne i ett kassaskåp, och gör en ny export")
	p("varje månad eller när många har börjat eller slutat.")
	p("")

	p("FÖRSLAG TILL DIRIGENTENS FRÅGOR")
	s := m.Suggestions
	row := func(label, v string) {
		if v == "" {
			v = "(okänt)"
		}
		p("  %-22s %s", label, v)
	}
	row("Företagets namn:", s.Company)
	row("Företagets domän:", s.Domain)
	row("Nät för klienter:", s.Subnet)
	row("Gammal AD-domän:", s.ADDomain)
	row("M365-tenant:", s.TenantDomain)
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
	p("ANVÄNDARE")
	p("  %d användare totalt, %d importeras (anvandare.csv).", len(b.Users), len(imp))
	p("  %d inaktiverade, %d inbyggda konton eller tjänstekonton, %d saknar förnamn eller efternamn.", disabled, system, noName)
	if noName > 0 {
		p("  Utan namn (lägg till för hand om de är personer):")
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
	p("GRUPPER")
	p("  %d grupper, %d tas med till den nya katalogen:", len(b.Groups), len(names))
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
		p("DATORER")
		p("  %d datorer och servrar.", len(b.Computers))
		var keys []string
		for k := range os {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := k
			if name == "" {
				name = "(okänt operativsystem)"
			}
			p("    %4d  %s", os[k], name)
		}
		if len(servers) > 0 {
			p("  Servrar (kontrollera vilka roller de hade):")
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
				kind = ", omvänd zon"
			}
			p("  %-40s %4d poster (+%d från AD själv)%s", z.Name, n, ad, kind)
		}
		p("")
	}

	if len(b.DHCP) > 0 {
		p("DHCP")
		for _, sc := range b.DHCP {
			state := "aktivt"
			if !sc.Active {
				state = "inaktivt"
			}
			p("  %-18s %s–%s, %s, %d fasta adresser (%s)", sc.Subnet, sc.Start, sc.End, state, len(sc.Reservations), sc.Name)
		}
		p("")
	}

	if len(b.Domains) > 0 || len(b.Licenses) > 0 {
		p("MICROSOFT 365")
		for _, d := range b.Domains {
			v := "ej verifierad"
			if d.Verified {
				v = "verifierad"
			}
			p("  domän %s (%s)", d.Name, v)
		}
		for _, l := range b.Licenses {
			p("  licens %s: %d av %d används", l.SKU, l.Consumed, l.Enabled)
		}
		p("")
	}

	if len(m.Warnings) > 0 {
		p("VARNINGAR")
		for _, w := range m.Warnings {
			p("  - %s", w)
		}
		p("")
	}

	p("SAMLA IN FÖR HAND (exporteras inte)")
	for _, line := range ManualChecklist {
		p("  [ ] %s", line)
	}
	return r.String()
}

// ManualChecklist är det som behövs vid en återuppbyggnad men som ec-export
// inte kan ta ut automatiskt.
var ManualChecklist = []string{
	"Inloggning till domänregistratorn och den publika DNS:en (för MX, SPF och M365-poster).",
	"Inloggning som global administratör i M365 och en reservinloggning utan MFA-beroende av företagets telefoner.",
	"Internetleverantörens uppgifter: fasta IP-adresser, gateway och kontakt till support.",
	"Brandväggens regler och portöppningar (vilka tjänster ska nås utifrån).",
	"Wi-Fi: nätverksnamn (SSID) och vilka nät som finns (gäst, kontor).",
	"VPN-anslutningar till leverantörer och andra kontor.",
	"Verksamhetskritiska program (affärssystem, lön, CAD ...) med licensnycklar och leverantörens kontaktuppgifter.",
	"Skrivare: modell och placering (IP-adresser finns i DHCP-reservationerna).",
	"Var säkerhetskopiorna finns och hur man läser tillbaka dem (filserver, affärssystem).",
	"Kontaktlista: ledning, IT-ansvarig, försäkringsbolag, CERT-SE och polis.",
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
