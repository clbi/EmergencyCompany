package company

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Change is a difference between two versions of the file.
type Change struct {
	// Path is what changed: a field ("company.name"), a whole part
	// ("dns.records") or an item in a list ("users.anna").
	Path string `json:"sokvag"`
	// Description is the change in plain text, for commit messages and the GUI.
	Description string `json:"beskrivning"`
	// Fixed means that the field cannot be changed without reinstalling. Setting
	// a fixed field that is missing is not a fixed change.
	Fixed bool `json:"fast,omitempty"`
}

// Diff gives the differences from a to b. a may be nil, like an empty file.
func Diff(a, b *Description) []Change {
	if a == nil {
		a = New()
	}
	if b == nil {
		b = New()
	}
	var out []Change
	for _, fl := range Answers {
		x, y := fl.Get(a), fl.Get(b)
		if x == y {
			continue
		}
		var d string
		switch {
		case x == "":
			d = fmt.Sprintf("Set %s to %q", fl.Path, y)
		case y == "":
			d = fmt.Sprintf("Remove %s", fl.Path)
		default:
			d = fmt.Sprintf("Change %s from %q to %q", fl.Path, x, y)
		}
		// A fixed field that is not set yet may be set: it is like answering
		// the plan's question.
		out = append(out, Change{Path: fl.Path, Description: d, Fixed: fl.Fixed && x != ""})
	}
	if a.Version != b.Version {
		out = append(out, Change{Path: "version", Description: fmt.Sprintf("Change the format version from %d to %d", a.Version, b.Version), Fixed: true})
	}
	out = append(out, diffList("dns.records", "the DNS record", a.DNS.Records, b.DNS.Records,
		func(p DNSPost) string { return p.Name + " " + p.Type + " " + p.Value })...)
	out = append(out, diffList("firewall.open", "the firewall opening", a.Firewall.Open, b.Firewall.Open,
		func(p Port) string { return fmt.Sprintf("%s/%d", p.Proto, p.Port) })...)
	if a.Backup.Time != b.Backup.Time {
		out = append(out, Change{Path: "backup.time", Description: fmt.Sprintf("Run the backup at %s", orDefault(b.Backup.Time, "01:00"))})
	}
	out = append(out, diffList("hosts", "the host", a.Hosts, b.Hosts, func(v Host) string { return v.Name })...)
	out = append(out, diffApps(a.Apps, b.Apps)...)
	out = append(out, diffWAF(a.WAF, b.WAF)...)
	out = append(out, diffPlacement(a.Placement(), b.Placement())...)
	out = append(out, diffList("groups", "the group", a.Groups, b.Groups, func(g Group) string { return g.Name })...)
	out = append(out, diffUsers(a.Users, b.Users)...)
	out = append(out, diffList("secrets", "the secret", a.Secrets, b.Secrets, func(s string) string { return s })...)
	out = append(out, diffList("vpn.devices", "the VPN device", a.VPN.Devices, b.VPN.Devices, VPNDevice.key)...)
	out = append(out, diffList("backup.disks", "the backup disk", a.Backup.Disks, b.Backup.Disks, func(s string) string { return s })...)
	out = append(out, diffClients(a.Clients, b.Clients)...)
	return out
}

// diffPlacement gives a change "placement.<service>" for each service that has
// moved between hosts, so that only that service's steps are rerun (ADR 0024).
func diffPlacement(a, b map[string]string) []Change {
	var out []Change
	for _, t := range MovableServices {
		if a[t] == b[t] {
			continue
		}
		to := "to the host " + b[t]
		if b[t] == "" {
			to = "back to the router"
		}
		out = append(out, Change{Path: "placement." + t, Description: "Move the service " + t + " " + to})
	}
	return out
}

// diffClients compares client management's policy: the update settings and
// the registry values as a whole, the programs one by one.
func diffClients(a, b *ClientPolicy) []Change {
	if a == nil && b == nil {
		return nil
	}
	if b == nil {
		return []Change{{Path: "clients", Description: "Remove the client policy (client management goes back to its default)"}}
	}
	if a == nil {
		return []Change{{Path: "clients", Description: "Set the client policy"}}
	}
	var out []Change
	if a.Updates != b.Updates {
		out = append(out, Change{Path: "clients.updates", Description: "Change the computers' updates"})
	}
	if !reflect.DeepEqual(a.Registry, b.Registry) {
		out = append(out, Change{Path: "clients.registry", Description: "Change the computers' registry values"})
	}
	if a.CheckinMinutes != b.CheckinMinutes {
		out = append(out, Change{Path: "clients.checkinMinutes", Description: fmt.Sprintf("Let the computers check in every %d minutes", max(b.CheckinMinutes, 5))})
	}
	out = append(out, diffList("clients.programs", "the program", a.Programs, b.Programs, Program.key)...)
	out = append(out, diffList("clients.apps", "the Windows program", a.Apps, b.Apps, func(id string) string { return id })...)
	out = append(out, diffList("clients.ubuntuApps", "the Ubuntu program", a.UbuntuApps, b.UbuntuApps, func(id string) string { return id })...)
	return out
}

// diffList compares two lists where key identifies an item.
func diffList[T any](path, noun string, a, b []T, key func(T) string) []Change {
	am, bm := map[string]T{}, map[string]T{}
	for _, x := range a {
		am[key(x)] = x
	}
	for _, x := range b {
		bm[key(x)] = x
	}
	var out []Change
	for _, k := range sortedKeys(bm) {
		x, ok := am[k]
		switch {
		case !ok:
			out = append(out, Change{Path: path + "." + k, Description: "Add " + noun + " " + k})
		case !reflect.DeepEqual(x, bm[k]):
			out = append(out, Change{Path: path + "." + k, Description: "Change " + noun + " " + k})
		}
	}
	for _, k := range sortedKeys(am) {
		if _, ok := bm[k]; !ok {
			out = append(out, Change{Path: path + "." + k, Description: "Remove " + noun + " " + k})
		}
	}
	return out
}

// diffUsers describes changed group memberships more clearly than "Change
// the user".
func diffUsers(a, b []User) []Change {
	am := map[string]User{}
	for _, u := range a {
		am[u.Username] = u
	}
	var out []Change
	for _, c := range diffList("users", "the user", a, b, func(u User) string { return u.Username }) {
		uid := strings.TrimPrefix(c.Path, "users.")
		var nu *User
		for i := range b {
			if b[i].Username == uid {
				nu = &b[i]
			}
		}
		was, existed := am[uid]
		switch {
		case nu != nil && !existed && len(nu.Groups) > 0:
			c.Description += " to " + strings.Join(nu.Groups, ", ")
		case nu != nil && existed:
			x, y := was, *nu
			x.Groups, y.Groups = nil, nil
			if reflect.DeepEqual(x, y) {
				var parts []string
				for _, g := range nu.Groups {
					if !slices.Contains(was.Groups, g) {
						parts = append(parts, "Add "+uid+" to "+g)
					}
				}
				for _, g := range was.Groups {
					if !slices.Contains(nu.Groups, g) {
						parts = append(parts, "Remove "+uid+" from "+g)
					}
				}
				c.Description = strings.Join(parts, ", ")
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

// CommitMessage makes a commit message from the changes: the first line is the
// first change and the rest are listed below.
func CommitMessage(changes []Change) string {
	if len(changes) == 0 {
		return "No changes"
	}
	first := changes[0].Description
	if len(changes) == 1 {
		return first
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s and more (%d changes)\n\n", first, len(changes))
	for _, c := range changes {
		b.WriteString("- " + c.Description + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// FixedChanges gives the changes that cannot be made in a running environment.
func FixedChanges(changes []Change) []Change {
	var out []Change
	for _, c := range changes {
		if c.Fixed {
			out = append(out, c)
		}
	}
	return out
}
