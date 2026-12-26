package ldap

import (
	"fmt"
	"sort"
	"strings"
)

// Attributes for the company's own mail server (ADR 0032). AttrMailbox is what
// the mail server knows the person's or the group's mailbox by. It is an
// address, but not one that anybody is told. It begins with the number, which is
// never used again, so that a new person with an earlier one's user name gets a
// mailbox of their own. AttrMailAlias are the addresses that are used. The first
// one is what emails are sent from.
const (
	AttrMailbox   = "ecMailbox"
	AttrMailAlias = "ecMailAlias"
)

// adminGroup gets the mail to the addresses every mail domain must have.
const adminGroup = "admins"

// requiredAddresses are the addresses other mail servers and people expect to
// reach someone at (RFC 2142).
var requiredAddresses = []string{"postmaster", "abuse", "hostmaster"}

// Entry is an entry in the LDAP tree. The attribute names are lower case.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

var lowerMailbox, lowerMailAlias = strings.ToLower(AttrMailbox), strings.ToLower(AttrMailAlias)

// BaseDN turns a domain into a base DN: exempel.se -> dc=exempel,dc=se.
func BaseDN(domain string) string {
	parts := strings.Split(strings.Trim(strings.ToLower(domain), "."), ".")
	for i, p := range parts {
		parts[i] = "dc=" + p
	}
	return strings.Join(parts, ",")
}

// NormalizeDN makes a DN comparable: lower case and no spaces around
// commas and equals signs.
func NormalizeDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if ok {
			p = strings.TrimSpace(k) + "=" + strings.TrimSpace(v)
		}
		parts[i] = strings.ToLower(strings.TrimSpace(p))
	}
	return strings.Join(parts, ",")
}

// mailbox is the name of a mailbox. No user or group can have it as its name,
// since those begin with a letter. The name in it is for people who look at the
// mail server, and is cut since 64 characters is the most there is room for.
func mailbox(number int, name string) string { return fmt.Sprintf("%d.%.32s", number, name) }

func peopleDN(base string) string { return "ou=people," + base }
func groupsDN(base string) string { return "ou=groups," + base }

// UserDN is a user's DN.
func UserDN(base, uid string) string { return "uid=" + uid + "," + peopleDN(base) }

// GroupDN is a group's DN.
func GroupDN(base, cn string) string { return "cn=" + cn + "," + groupsDN(base) }

// Entries builds the whole tree under base.
func (d *Directory) Entries(base, domain string) []Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	dc := strings.SplitN(strings.Trim(domain, "."), ".", 2)[0]
	out := []Entry{
		{DN: base, Attrs: map[string][]string{"objectclass": {"top", "domain", "dcObject"}, "dc": {dc}}},
		{DN: peopleDN(base), Attrs: map[string][]string{"objectclass": {"top", "organizationalUnit"}, "ou": {"people"}}},
		{DN: groupsDN(base), Attrs: map[string][]string{"objectclass": {"top", "organizationalUnit"}, "ou": {"groups"}}},
	}
	at := "@" + strings.ToLower(strings.Trim(domain, "."))
	// taken are the names that are someone's address.
	taken := map[string]bool{}
	for uid, u := range d.users {
		taken[uid], taken[mailbox(u.UIDNumber, uid)] = true, true
	}
	for cn, g := range d.groups {
		taken[mailbox(g.GIDNumber, cn)] = true
	}
	uids := make([]string, 0, len(d.users))
	for uid := range d.users {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	for _, uid := range uids {
		u := d.users[uid]
		attrs := map[string][]string{
			"objectclass":   {"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"},
			"uid":           {u.UID},
			"cn":            {u.DisplayName},
			"givenname":     {u.GivenName},
			"sn":            {u.Surname},
			"displayname":   {u.DisplayName},
			"uidnumber":     {fmt.Sprint(u.UIDNumber)},
			"gidnumber":     {fmt.Sprint(usersGIDNumber)},
			"homedirectory": {"/home/" + u.UID},
			"loginshell":    {"/bin/bash"},
		}
		if u.Mail != "" {
			attrs["mail"] = []string{u.Mail}
		}
		attrs[lowerMailbox] = []string{mailbox(u.UIDNumber, uid) + at}
		if local, ok := strings.CutSuffix(strings.ToLower(u.Mail), at); ok && local != uid && !taken[local] && d.groups[local] == nil {
			attrs[lowerMailAlias] = []string{local + at}
			taken[local] = true
		}
		attrs[lowerMailAlias] = append(attrs[lowerMailAlias], uid+at)
		if u.Phone != "" {
			attrs["telephonenumber"] = []string{u.Phone}
		}
		if u.Title != "" {
			attrs["title"] = []string{u.Title}
		}
		if u.Disabled {
			attrs["nsaccountlock"] = []string{"TRUE"}
		}
		for _, g := range d.groupsOfLocked(uid) {
			attrs["memberof"] = append(attrs["memberof"], GroupDN(base, g))
		}
		out = append(out, Entry{DN: UserDN(base, uid), Attrs: attrs})
	}
	cns := make([]string, 0, len(d.groups))
	for cn := range d.groups {
		cns = append(cns, cn)
	}
	sort.Strings(cns)
	for _, cn := range cns {
		g := d.groups[cn]
		attrs := map[string][]string{
			"objectclass": {"top", "groupOfNames", "posixGroup"},
			"cn":          {g.CN},
			"gidnumber":   {fmt.Sprint(g.GIDNumber)},
		}
		// A group with the same name as a person has no mailbox of its own.
		if !taken[cn] {
			attrs[lowerMailbox] = []string{mailbox(g.GIDNumber, cn) + at}
			attrs[lowerMailAlias] = []string{cn + at}
		}
		if cn == adminGroup {
			for _, a := range requiredAddresses {
				if !taken[a] && d.groups[a] == nil {
					attrs[lowerMailAlias] = append(attrs[lowerMailAlias], a+at)
				}
			}
		}
		if g.Description != "" {
			attrs["description"] = []string{g.Description}
		}
		for _, m := range g.Members {
			attrs["member"] = append(attrs["member"], UserDN(base, m))
			attrs["memberuid"] = append(attrs["memberuid"], m)
		}
		out = append(out, Entry{DN: GroupDN(base, cn), Attrs: attrs})
	}
	return out
}

// InScope says whether dn is within the search's base and scope.
// scope: 0 = only the base, 1 = direct children, 2 = the whole subtree.
func InScope(dn, base string, scope int) bool {
	dn, base = NormalizeDN(dn), NormalizeDN(base)
	switch scope {
	case 0:
		return dn == base
	case 1:
		parent := ""
		if _, rest, ok := strings.Cut(dn, ","); ok {
			parent = rest
		}
		return parent == base
	default:
		return dn == base || base == "" || strings.HasSuffix(dn, ","+base)
	}
}
