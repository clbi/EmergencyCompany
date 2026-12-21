package miljo

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Andring is a difference between two versions of the file.
type Andring struct {
	// Sokvag is what changed: a field ("foretag.namn"), a whole part
	// ("dns.poster") or an item in a list ("anvandare.anna").
	Sokvag string `json:"sokvag"`
	// Beskrivning is the change in plain text, for commit messages and the GUI.
	Beskrivning string `json:"beskrivning"`
	// Fast means that the field cannot be changed without reinstalling. Setting
	// a fixed field that is missing is not a fixed change.
	Fast bool `json:"fast,omitempty"`
}

// Diff gives the differences from a to b. a may be nil, like an empty file.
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
			d = fmt.Sprintf("Set %s to %q", fl.Sokvag, y)
		case y == "":
			d = fmt.Sprintf("Remove %s", fl.Sokvag)
		default:
			d = fmt.Sprintf("Change %s from %q to %q", fl.Sokvag, x, y)
		}
		// A fixed field that is not set yet may be set: it is like answering
		// the plan's question.
		out = append(out, Andring{Sokvag: fl.Sokvag, Beskrivning: d, Fast: fl.Fast && x != ""})
	}
	if a.Version != b.Version {
		out = append(out, Andring{Sokvag: "version", Beskrivning: fmt.Sprintf("Change the format version from %d to %d", a.Version, b.Version), Fast: true})
	}
	out = append(out, diffList("dns.poster", "the DNS record", a.DNS.Poster, b.DNS.Poster,
		func(p DNSPost) string { return p.Namn + " " + p.Typ + " " + p.Varde })...)
	out = append(out, diffList("brandvagg.oppna", "the firewall opening", a.Brandvagg.Oppna, b.Brandvagg.Oppna,
		func(p Port) string { return fmt.Sprintf("%s/%d", p.Proto, p.Port) })...)
	if a.Backup.Klockslag != b.Backup.Klockslag {
		out = append(out, Andring{Sokvag: "backup.klockslag", Beskrivning: fmt.Sprintf("Run the backup at %s", orDefault(b.Backup.Klockslag, "01:00"))})
	}
	out = append(out, diffList("varder", "the host", a.Varder, b.Varder, func(v Vard) string { return v.Namn })...)
	out = append(out, diffPlacement(a.Placement(), b.Placement())...)
	out = append(out, diffList("grupper", "the group", a.Grupper, b.Grupper, func(g Grupp) string { return g.Namn })...)
	out = append(out, diffUsers(a.Anvandare, b.Anvandare)...)
	out = append(out, diffList("hemligheter", "the secret", a.Hemligheter, b.Hemligheter, func(s string) string { return s })...)
	out = append(out, diffList("vpn.enheter", "the VPN device", a.VPN.Devices, b.VPN.Devices, VPNDevice.key)...)
	out = append(out, diffList("backup.diskar", "the backup disk", a.Backup.Disks, b.Backup.Disks, func(s string) string { return s })...)
	out = append(out, diffClients(a.Clients, b.Clients)...)
	return out
}

// diffPlacement gives a change "plats.<service>" for each service that has
// moved between hosts, so that only that service's steps are rerun (ADR 0024).
func diffPlacement(a, b map[string]string) []Andring {
	var out []Andring
	for _, t := range MovableServices {
		if a[t] == b[t] {
			continue
		}
		to := "to the host " + b[t]
		if b[t] == "" {
			to = "back to the router"
		}
		out = append(out, Andring{Sokvag: "plats." + t, Beskrivning: "Move the service " + t + " " + to})
	}
	return out
}

// diffClients compares client management's policy: the update settings and
// the registry values as a whole, the programs one by one.
func diffClients(a, b *ClientPolicy) []Andring {
	if a == nil && b == nil {
		return nil
	}
	if b == nil {
		return []Andring{{Sokvag: "klienter", Beskrivning: "Remove the client policy (client management goes back to its default)"}}
	}
	if a == nil {
		return []Andring{{Sokvag: "klienter", Beskrivning: "Set the client policy"}}
	}
	var out []Andring
	if a.Updates != b.Updates {
		out = append(out, Andring{Sokvag: "klienter.uppdateringar", Beskrivning: "Change the computers' updates"})
	}
	if !reflect.DeepEqual(a.Registry, b.Registry) {
		out = append(out, Andring{Sokvag: "klienter.register", Beskrivning: "Change the computers' registry values"})
	}
	if a.CheckinMinutes != b.CheckinMinutes {
		out = append(out, Andring{Sokvag: "klienter.incheckning", Beskrivning: fmt.Sprintf("Let the computers check in every %d minutes", max(b.CheckinMinutes, 5))})
	}
	out = append(out, diffList("klienter.program", "the program", a.Programs, b.Programs, Program.key)...)
	return out
}

// diffList compares two lists where key identifies an item.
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
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Add " + noun + " " + k})
		case !reflect.DeepEqual(x, bm[k]):
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Change " + noun + " " + k})
		}
	}
	for _, k := range sortedKeys(am) {
		if _, ok := bm[k]; !ok {
			out = append(out, Andring{Sokvag: path + "." + k, Beskrivning: "Remove " + noun + " " + k})
		}
	}
	return out
}

// diffUsers describes changed group memberships more clearly than "Change
// the user".
func diffUsers(a, b []Anvandare) []Andring {
	am := map[string]Anvandare{}
	for _, u := range a {
		am[u.Anvandarnamn] = u
	}
	var out []Andring
	for _, c := range diffList("anvandare", "the user", a, b, func(u Anvandare) string { return u.Anvandarnamn }) {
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
			c.Beskrivning += " to " + strings.Join(nu.Grupper, ", ")
		case nu != nil && existed:
			x, y := was, *nu
			x.Grupper, y.Grupper = nil, nil
			if reflect.DeepEqual(x, y) {
				var parts []string
				for _, g := range nu.Grupper {
					if !slices.Contains(was.Grupper, g) {
						parts = append(parts, "Add "+uid+" to "+g)
					}
				}
				for _, g := range was.Grupper {
					if !slices.Contains(nu.Grupper, g) {
						parts = append(parts, "Remove "+uid+" from "+g)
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

// Meddelande makes a commit message from the changes: the first line is the
// first change and the rest are listed below.
func Meddelande(changes []Andring) string {
	if len(changes) == 0 {
		return "No changes"
	}
	first := changes[0].Beskrivning
	if len(changes) == 1 {
		return first
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s and more (%d changes)\n\n", first, len(changes))
	for _, c := range changes {
		b.WriteString("- " + c.Beskrivning + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// Fasta gives the changes that cannot be made in a running environment.
func Fasta(changes []Andring) []Andring {
	var out []Andring
	for _, c := range changes {
		if c.Fast {
			out = append(out, c)
		}
	}
	return out
}
