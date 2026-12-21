package dirfile

import (
	"context"
	"slices"
	"testing"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

type memDir struct {
	users  map[string]ldap.User
	groups map[string]ldap.Group
}

func (d *memDir) Users(context.Context) ([]ldap.User, error) {
	var out []ldap.User
	for _, u := range d.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b ldap.User) int { return compare(a.UID, b.UID) })
	return out, nil
}
func (d *memDir) Groups(context.Context) ([]ldap.Group, error) {
	var out []ldap.Group
	for _, g := range d.groups {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b ldap.Group) int { return compare(a.CN, b.CN) })
	return out, nil
}
func (d *memDir) PutUser(_ context.Context, u ldap.User) (ldap.User, error) {
	d.users[u.UID] = u
	return u, nil
}
func (d *memDir) DeleteUser(_ context.Context, uid string) error { delete(d.users, uid); return nil }
func (d *memDir) PutGroup(_ context.Context, g ldap.Group) (ldap.Group, error) {
	d.groups[g.CN] = g
	return g, nil
}
func (d *memDir) DeleteGroup(_ context.Context, cn string) error { delete(d.groups, cn); return nil }

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// A file applied to the directory reads back as the same users and groups,
// with the display name filled in, and a second Apply changes nothing.
func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	d := &memDir{users: map[string]ldap.User{}, groups: map[string]ldap.Group{}}
	f := miljo.Ny()
	f.Grupper = []miljo.Grupp{{Namn: "ekonomi", Beskrivning: "Ekonomi"}, {Namn: "admins"}}
	f.Anvandare = []miljo.Anvandare{
		{Anvandarnamn: "anna", Fornamn: "Anna", Efternamn: "A", Grupper: []string{"ekonomi", "admins"}},
		{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg", Visningsnamn: "Bosse", Epost: "bo@contoso.se", Avstangd: true},
	}
	users, groups, _ := readBoth(ctx, d)
	if n, err := Apply(ctx, d, f, users, groups); err != nil || n != 4 {
		t.Fatalf("%d %v", n, err)
	}
	g, u, err := Read(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(g) != 2 || len(u) != 2 {
		t.Fatalf("%+v %+v", g, u)
	}
	if u[0].Visningsnamn != "Anna A" || !slices.Equal(u[0].Grupper, []string{"admins", "ekonomi"}) {
		t.Errorf("anna = %+v", u[0])
	}
	if u[1].Visningsnamn != "Bosse" || !u[1].Avstangd || u[1].Epost != "bo@contoso.se" {
		t.Errorf("bo = %+v", u[1])
	}
	want := Wanted(f)
	if want[0].Visningsnamn != "Anna A" || f.Anvandare[0].Visningsnamn != "" {
		t.Errorf("Wanted changed the file or missed the display name: %+v", want)
	}
	users, groups, _ = readBoth(ctx, d)
	if n, _ := Apply(ctx, d, f, users, groups); n != 0 {
		t.Errorf("the second time %d changes", n)
	}
}

func readBoth(ctx context.Context, d *memDir) ([]ldap.User, []ldap.Group, error) {
	u, _ := d.Users(ctx)
	g, err := d.Groups(ctx)
	return u, g, err
}
