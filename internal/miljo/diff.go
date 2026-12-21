package miljo

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Andring är en skillnad mellan två versioner av filen.
type Andring struct {
	// Sokvag är vad som ändrats: ett fält ("foretag.namn"), en hel del
	// ("dns.poster") eller en sak i en lista ("anvandare.anna").
	Sokvag string `json:"sokvag"`
	// Beskrivning är ändringen i klartext, för commit-meddelanden och GUI:t.
	Beskrivning string `json:"beskrivning"`
	// Fast betyder att fältet inte kan ändras utan att installera om. Att
	// sätta ett fast fält som saknas är ingen fast ändring.
	Fast bool `json:"fast,omitempty"`
}

// Diff ger skillnaderna från a till b. a kan vara nil, som en tom fil.
func Diff(a, b *Foretaget) []Andring {
	if a == nil {
		a = Ny()
	}
	if b == nil {
		b = Ny()
	}
	var out []Andring
	for _, fl := range Svar {
		x, y := fl.Get(a), fl.Get(b)
		if x == y {
			continue
		}
		var d string
		switch {
		case x == "":
			d = fmt.Sprintf("Sätt %s till %q", fl.Sokvag, y)
		case y == "":
			d = fmt.Sprintf("Ta bort %s", fl.Sokvag)
		default:
			d = fmt.Sprintf("Ändra %s från %q till %q", fl.Sokvag, x, y)
		}
		// Ett fast fält som inte är satt än får sättas: det är som att svara
		// på planens fråga.
		out = append(out, Andring{Sokvag: fl.Sokvag, Beskrivning: d, Fast: fl.Fast && x != ""})
	}
	if a.Version != b.Version {
		out = append(out, Andring{Sokvag: "version", Beskrivning: fmt.Sprintf("Byt formatets version från %d till %d", a.Version, b.Version), Fast: true})
	}
	out = append(out, diffList("dns.poster", "DNS-posten", a.DNS.Poster, b.DNS.Poster,
		func(p DNSPost) string { return p.Namn + " " + p.Typ + " " + p.Varde })...)
	out = append(out, diffList("brandvagg.oppna", "öppningen i brandväggen", a.Brandvagg.Oppna, b.Brandvagg.Oppna,
		func(p Port) string { return fmt.Sprintf("%s/%d", p.Proto, p.Port) })...)
	if a.Backup.Klockslag != b.Backup.Klockslag {
		out = append(out, Andring{Sokvag: "backup.klockslag", Beskrivning: fmt.Sprintf("Kör backupen kl. %s", orDefault(b.Backup.Klockslag, "01:00"))})
	}
	out = append(out, diffList("varder", "värden", a.Varder, b.Varder, func(v Vard) string { return v.Namn })...)
	out = append(out, diffList("grupper", "gruppen", a.Grupper, b.Grupper, func(g Grupp) string { return g.Namn })...)
	out = append(out, diffUsers(a.Anvandare, b.Anvandare)...)
	out = append(out, diffList("hemligheter", "hemligheten", a.Hemligheter, b.Hemligheter, func(s string) string { return s })...)
	return out
}

// diffList jämför två listor där key identifierar en sak.
func diffList[T any](path, noun string, a, b []T, key func(T) string) []Andring {
	am, bm := map[string]T{}, map[string]T{}
	for _, x := range a {
		am[key(x)] = x
	}
	for _, x := range b {
		bm[key(x)] = x
	}
	var out []Andring
	for _, k := range sortedKeys(bm) {
		x, ok := am[k]
		switch {
		case !ok:
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Lägg till " + noun + " " + k})
		case !reflect.DeepEqual(x, bm[k]):
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Ändra " + noun + " " + k})
		}
	}
	for _, k := range sortedKeys(am) {
		if _, ok := bm[k]; !ok {
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Ta bort " + noun + " " + k})
		}
	}
	return out
}

// diffUsers beskriver ändrade gruppmedlemskap tydligare än "Ändra
// användaren".
func diffUsers(a, b []Anvandare) []Andring {
	am := map[string]Anvandare{}
	for _, u := range a {
		am[u.Anvandarnamn] = u
	}
	var out []Andring
	for _, c := range diffList("anvandare", "användaren", a, b, func(u Anvandare) string { return u.Anvandarnamn }) {
		uid := strings.TrimPrefix(c.Sokvag, "anvandare.")
		var nu *Anvandare
		for i := range b {
			if b[i].Anvandarnamn == uid {
				nu = &b[i]
			}
		}
		was, existed := am[uid]
		switch {
		case nu != nil && !existed && len(nu.Grupper) > 0:
			c.Beskrivning += " i " + strings.Join(nu.Grupper, ", ")
		case nu != nil && existed:
			x, y := was, *nu
			x.Grupper, y.Grupper = nil, nil
			if reflect.DeepEqual(x, y) {
				var parts []string
				for _, g := range nu.Grupper {
					if !slices.Contains(was.Grupper, g) {
						parts = append(parts, "Lägg till "+uid+" i "+g)
					}
				}
				for _, g := range was.Grupper {
					if !slices.Contains(nu.Grupper, g) {
						parts = append(parts, "Ta bort "+uid+" ur "+g)
					}
				}
				c.Beskrivning = strings.Join(parts, ", ")
			}
		}
		out = append(out, c)
	}
	return out
}

func sortedKeys[T any](m map[string]T) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Meddelande gör ett commit-meddelande av ändringarna: första raden är den
// första ändringen och resten listas under.
func Meddelande(changes []Andring) string {
	if len(changes) == 0 {
		return "Inga ändringar"
	}
	first := changes[0].Beskrivning
	if len(changes) == 1 {
		return first
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s med flera (%d ändringar)\n\n", first, len(changes))
	for _, c := range changes {
		b.WriteString("- " + c.Beskrivning + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// Fasta ger de ändringar som inte kan göras i en körande miljö.
func Fasta(changes []Andring) []Andring {
	var out []Andring
	for _, c := range changes {
		if c.Fast {
			out = append(out, c)
		}
	}
	return out
}
