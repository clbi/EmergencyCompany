// Package dirfile maps the company's users and groups between the directory
// (LDAP) and the company description in the environment repo, in both
// directions (ADR 0022). Reading the directory into the file, comparing the
// two and making the directory like the file all go through here, so the
// rules for how a user is described (display name, sorted groups) are in one
// place.
package dirfile

import (
	"context"
	"fmt"
	"slices"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// Reader reads the directory.
type Reader interface {
	Users(ctx context.Context) ([]ldap.User, error)
	Groups(ctx context.Context) ([]ldap.Group, error)
}

// Writer changes the directory.
type Writer interface {
	PutUser(ctx context.Context, u ldap.User) (ldap.User, error)
	DeleteUser(ctx context.Context, uid string) error
	PutGroup(ctx context.Context, g ldap.Group) (ldap.Group, error)
	DeleteGroup(ctx context.Context, cn string) error
}

// FromDirectory describes users and groups from the directory as in the file.
// Each user's groups are sorted.
func FromDirectory(users []ldap.User, groups []ldap.Group) ([]miljo.Grupp, []miljo.Anvandare) {
	var fg []miljo.Grupp
	member := map[string][]string{}
	for _, g := range groups {
		fg = append(fg, miljo.Grupp{Namn: g.CN, Beskrivning: g.Description})
		for _, uid := range g.Members {
			member[uid] = append(member[uid], g.CN)
		}
	}
	var fu []miljo.Anvandare
	for _, u := range users {
		gs := member[u.UID]
		slices.Sort(gs)
		fu = append(fu, miljo.Anvandare{Anvandarnamn: u.UID, Fornamn: u.GivenName, Efternamn: u.Surname,
			Visningsnamn: u.DisplayName, Epost: u.Mail, Avstangd: u.Disabled, Grupper: gs})
	}
	return fg, fu
}

// Read reads the directory and describes it as in the file.
func Read(ctx context.Context, d Reader) ([]miljo.Grupp, []miljo.Anvandare, error) {
	users, err := d.Users(ctx)
	if err != nil {
		return nil, nil, err
	}
	groups, err := d.Groups(ctx)
	if err != nil {
		return nil, nil, err
	}
	g, u := FromDirectory(users, groups)
	return g, u, nil
}

// DisplayName is the user's display name: the one in the file, or the first
// name and the surname.
func DisplayName(a miljo.Anvandare) string {
	if a.Visningsnamn != "" {
		return a.Visningsnamn
	}
	return a.Fornamn + " " + a.Efternamn
}

// Wanted are the file's users as the directory should have them, with the
// display name filled in.
func Wanted(f *miljo.Foretaget) []miljo.Anvandare {
	out := slices.Clone(f.Anvandare)
	for i := range out {
		out[i].Visningsnamn = DisplayName(out[i])
	}
	return out
}

// ToDirectory is the file's user as a directory user.
func ToDirectory(a miljo.Anvandare) ldap.User {
	return ldap.User{UID: a.Anvandarnamn, GivenName: a.Fornamn, Surname: a.Efternamn, DisplayName: DisplayName(a),
		Mail: a.Epost, Disabled: a.Avstangd}
}

// Apply makes the directory like f, given what it has now, and gives the
// number of changes. Passwords are left alone.
func Apply(ctx context.Context, d Writer, f *miljo.Foretaget, users []ldap.User, groups []ldap.Group) (int, error) {
	n := 0
	have := map[string]ldap.User{}
	for _, u := range users {
		have[u.UID] = u
	}
	members := map[string][]string{}
	want := map[string]bool{}
	for _, a := range f.Anvandare {
		want[a.Anvandarnamn] = true
		for _, g := range a.Grupper {
			members[g] = append(members[g], a.Anvandarnamn)
		}
		u := ToDirectory(a)
		if old, ok := have[u.UID]; ok {
			cmp := old
			cmp.UIDNumber, cmp.PasswordHash, cmp.NTHash = 0, "", ""
			if cmp == u {
				continue
			}
		}
		if _, err := d.PutUser(ctx, u); err != nil {
			return n, fmt.Errorf("the user %s: %w", u.UID, err)
		}
		n++
	}
	haveGroup := map[string]ldap.Group{}
	for _, g := range groups {
		haveGroup[g.CN] = g
	}
	wantGroup := map[string]bool{}
	for _, g := range f.Grupper {
		wantGroup[g.Namn] = true
		m := members[g.Namn]
		slices.Sort(m)
		if old, ok := haveGroup[g.Namn]; ok {
			om := slices.Clone(old.Members)
			slices.Sort(om)
			if old.Description == g.Beskrivning && slices.Equal(om, m) {
				continue
			}
		}
		if m == nil {
			m = []string{}
		}
		if _, err := d.PutGroup(ctx, ldap.Group{CN: g.Namn, Description: g.Beskrivning, Members: m}); err != nil {
			return n, fmt.Errorf("the group %s: %w", g.Namn, err)
		}
		n++
	}
	for _, u := range users {
		if !want[u.UID] {
			if err := d.DeleteUser(ctx, u.UID); err != nil {
				return n, fmt.Errorf("delete the user %s: %w", u.UID, err)
			}
			n++
		}
	}
	for _, g := range groups {
		if !wantGroup[g.CN] {
			if err := d.DeleteGroup(ctx, g.CN); err != nil {
				return n, fmt.Errorf("delete the group %s: %w", g.CN, err)
			}
			n++
		}
	}
	return n, nil
}
