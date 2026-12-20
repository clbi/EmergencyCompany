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
		"skapa användare anna", "sätt lösenord anna", "slå på användare anna",
		"skapa användare bo",
		"lägg till medlemmar Domain Admins",
		"skapa grupp admins", "lägg till medlemmar admins",
		"skapa grupp alla", "lägg till medlemmar alla",
	}
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("första synken:\n%v\nvill ha\n%v", got, exp)
	}
	for _, op := range ops {
		st.Apply(op)
	}
	if !st.Groups[DomainAdmins].Builtin || st.Users["anna"].Disabled || !st.Users["bo"].Disabled {
		t.Fatalf("tillstånd: %+v", st)
	}
	// Klartextlösenordet lämnas bara ut en gång; NT-hashen är redan satt.
	anna.Password = ""
	want.Users[0] = anna
	if ops := Plan(want, st); len(ops) != 0 {
		t.Fatalf("andra synken borde vara tom: %v", kinds(ops))
	}

	// bo får lösenord, anna lämnar admins, alla tas bort och anna byter namn.
	want.Users[1] = user("bo", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	want.Users[0].DisplayName = "Anna Ny"
	want.Groups = []ldap.Group{{CN: "admins"}}
	ops = Plan(want, st)
	exp = []string{
		"uppdatera användare anna",
		"sätt NT-hash bo", "slå på användare bo",
		"ta bort grupp alla",
		"ta bort medlemmar Domain Admins",
		"ta bort medlemmar admins",
	}
	if got := kinds(ops); !reflect.DeepEqual(got, exp) {
		t.Fatalf("ändringar:\n%v\nvill ha\n%v", got, exp)
	}
	for _, op := range ops {
		st.Apply(op)
	}
	// bo tas bort ur katalogen.
	want.Users = want.Users[:1]
	ops = Plan(want, st)
	if got := kinds(ops); !reflect.DeepEqual(got, []string{"ta bort användare bo"}) {
		t.Fatalf("borttagning: %v", got)
	}
	st.Apply(ops[0])
	if _, ok := st.Users["bo"]; ok {
		t.Fatal("bo finns kvar")
	}
	if _, ok := st.Groups[DomainAdmins]; !ok {
		t.Fatal("Domain Admins får aldrig tas bort")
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
	if got := kinds(ops); !reflect.DeepEqual(got, []string{"skapa användare cia", "sätt NT-hash cia"}) {
		t.Fatalf("%v", got)
	}
}

func TestBaseDN(t *testing.T) {
	if got := BaseDN("ad.Exempel.se"); got != "DC=ad,DC=exempel,DC=se" {
		t.Fatal(got)
	}
}
