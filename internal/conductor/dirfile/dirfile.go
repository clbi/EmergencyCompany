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

	"github.com/clbi/emergencycompany/internal/company"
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
func FromDirectory(users []ldap.User, groups []ldap.Group) ([]company.Group, []company.User) {
	var fg []company.Group
	member := map[string][]string{}
	for _, g := range groups {
		fg = append(fg, company.Group{Name: g.CN, Description: g.Description})
		for _, uid := range g.Members {
			member[uid] = append(member[uid], g.CN)
		}
	}
	var fu []company.User
	for _, u := range users {
		gs := member[u.UID]
		slices.Sort(gs)
		fu = append(fu, company.User{Username: u.UID, GivenName: u.GivenName, Surname: u.Surname,
			DisplayName: u.DisplayName, Email: u.Mail, Phone: u.Phone, Title: u.Title, Disabled: u.Disabled, Groups: gs})
	}
	return fg, fu
}

// Read reads the directory and describes it as in the file.
func Read(ctx context.Context, d Reader) ([]company.Group, []company.User, error) {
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
func DisplayName(a company.User) string {
	if a.DisplayName != "" {
		return a.DisplayName
	}
	return a.GivenName + " " + a.Surname
}

// Wanted are the file's users as the directory should have them, with the
// display name filled in.
func Wanted(f *company.Description) []company.User {
	out := slices.Clone(f.Users)
	for i := range out {
		out[i].DisplayName = DisplayName(out[i])
	}
	return out
}

// ToDirectory is the file's user as a directory user.
func ToDirectory(a company.User) ldap.User {
	return ldap.User{UID: a.Username, GivenName: a.GivenName, Surname: a.Surname, DisplayName: DisplayName(a),
		Mail: a.Email, Phone: a.Phone, Title: a.Title, Disabled: a.Disabled}
}

// Apply makes the directory like f, given what it has now, and gives the
// number of changes. Passwords are left alone.
func Apply(ctx context.Context, d Writer, f *company.Description, users []ldap.User, groups []ldap.Group) (int, error) {
	n := 0
	have := map[string]ldap.User{}
	for _, u := range users {
		have[u.UID] = u
	}
	members := map[string][]string{}
	want := map[string]bool{}
	for _, a := range f.Users {
		want[a.Username] = true
		for _, g := range a.Groups {
			members[g] = append(members[g], a.Username)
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
	for _, g := range f.Groups {
		wantGroup[g.Name] = true
		m := members[g.Name]
		slices.Sort(m)
		if old, ok := haveGroup[g.Name]; ok {
			om := slices.Clone(old.Members)
			slices.Sort(om)
			if old.Description == g.Description && slices.Equal(om, m) {
				continue
			}
		}
		if m == nil {
			m = []string{}
		}
		if _, err := d.PutGroup(ctx, ldap.Group{CN: g.Name, Description: g.Description, Members: m}); err != nil {
			return n, fmt.Errorf("the group %s: %w", g.Name, err)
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
