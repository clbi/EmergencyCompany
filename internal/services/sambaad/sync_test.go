package sambaad

import (
	"reflect"
	"testing"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func user(uid string, hash string) ldap.SyncUser {
	return ldap.SyncUser{User: ldap.User{UID: uid, GivenName: "F", Surname: "E", DisplayName: "F E", NTHash: hash}}
}

func kinds(ops []Op) []string {
	var out []string
	for _, o := range ops {
		out = append(out, string(o.Kind)+" "+o.Name)
	}
	return out
}

func TestPlanConverges(t *testing.T) {
	st := &State{Users: map[string]UserState{}, Groups: map[string]GroupState{}}
	anna := user("anna", "8846f7eaee8fb117ad06bdd830b7586c")
	anna.Password = "password"
	want := ldap.SyncData{
		Users: []ldap.SyncUser{anna, user("bo", ""), user("administrator", "x")},
		Groups: []ldap.Group{
			{CN: "admins", Members: []string{"anna"}},
			{CN: "alla", Members: []string{"anna", "bo", "okand"}},
		},
	}
	ops := Plan(want, st)
	got := kinds(ops)
	exp := []string{
		"create user anna", "set password anna", "enable user anna",
		"create user bo",
		"add members Domain Admins",
		"create group admins", "add members admins",
		"create group alla", "add members alla",
	}
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("first sync:\n%v\nwant\n%v", got, exp)
	}
	for _, op := range ops {
		st.Apply(op)
	}
	if !st.Groups[DomainAdmins].Builtin || st.Users["anna"].Disabled || !st.Users["bo"].Disabled {
		t.Fatalf("state: %+v", st)
	}
	// The plain-text password is handed out only once; the NT hash is already set.
	anna.Password = ""
	want.Users[0] = anna
	if ops := Plan(want, st); len(ops) != 0 {
		t.Fatalf("andra synken borde vara tom: %v", kinds(ops))
	}

	// bo gets a password, anna leaves admins, alla is removed and anna changes name.
	want.Users[1] = user("bo", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	want.Users[0].DisplayName = "Anna Ny"
	want.Groups = []ldap.Group{{CN: "admins"}}
	ops = Plan(want, st)
	exp = []string{
		"update user anna",
		"set NT hash bo", "enable user bo",
		"delete group alla",
		"remove members Domain Admins",
		"remove members admins",
	}
	if got := kinds(ops); !reflect.DeepEqual(got, exp) {
		t.Fatalf("changes:\n%v\nwant\n%v", got, exp)
	}
	for _, op := range ops {
		st.Apply(op)
	}
	// bo is removed from the directory.
	want.Users = want.Users[:1]
	ops = Plan(want, st)
	if got := kinds(ops); !reflect.DeepEqual(got, []string{"delete user bo"}) {
		t.Fatalf("borttagning: %v", got)
	}
	st.Apply(ops[0])
	if _, ok := st.Users["bo"]; ok {
		t.Fatal("bo remains")
	}
	if _, ok := st.Groups[DomainAdmins]; !ok {
		t.Fatal("Domain Admins must never be removed")
	}
	if ops := Plan(want, st); len(ops) != 0 {
		t.Fatalf("sista synken borde vara tom: %v", kinds(ops))
	}
}

func TestDisabledUserStaysDisabled(t *testing.T) {
	st := &State{Users: map[string]UserState{}, Groups: map[string]GroupState{}}
	u := user("cia", "8846f7eaee8fb117ad06bdd830b7586c")
	u.Disabled = true
	ops := Plan(ldap.SyncData{Users: []ldap.SyncUser{u}}, st)
	if got := kinds(ops); !reflect.DeepEqual(got, []string{"create user cia", "set NT hash cia"}) {
		t.Fatalf("%v", got)
	}
}

func TestBaseDN(t *testing.T) {
	if got := BaseDN("ad.Exempel.se"); got != "DC=ad,DC=exempel,DC=se" {
		t.Fatal(got)
	}
}
