package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// Med dirigentens riktiga plan kör en ändrad användare bara stegen för
// användarna, och en ändrad DNS-post bara DNS-steget.
func TestAvstamningBerordaStegIPlanen(t *testing.T) {
	env := &Env{StateDir: t.TempDir()}
	eng, err := plan.New(Steps(env), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := miljo.Parse([]byte("version: 1\nforetag: {namn: Contoso, doman: contoso.se}\n"))
	for _, tc := range []struct {
		namn  string
		andra func(f *miljo.Foretaget)
		want  string
	}{
		{"användare", func(f *miljo.Foretaget) {
			f.Grupper = []miljo.Grupp{{Namn: "ekonomi"}}
			f.Anvandare = []miljo.Anvandare{{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg", Grupper: []string{"ekonomi"}}}
		}, "anvandare"},
		{"dns-post", func(f *miljo.Foretaget) {
			f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}}
		}, "dns"},
		{"brandvägg", func(f *miljo.Foretaget) { f.Brandvagg.Oppna = []miljo.Port{{Proto: "tcp", Port: 443}} }, "router"},
	} {
		t.Run(tc.namn, func(t *testing.T) {
			cur := old.Kopia()
			tc.andra(cur)
			got := eng.Affected(change(old, cur, miljo.Diff(old, cur)))
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("berörda steg = %v, vill ha %s", got, tc.want)
			}
		})
	}
}

// fakeEngine är planmotorn för avstämningen: stegen blir klara direkt.
type fakeEngine struct {
	mu      sync.Mutex
	changes []plan.Change
	fail    string
}

func (f *fakeEngine) Reconcile(c plan.Change) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.changes = append(f.changes, c)
	return []string{"anvandare", "dns"}, nil
}

func (f *fakeEngine) AffectedTitles(c plan.Change) []string {
	var out []string
	for _, p := range c.Paths {
		if strings.HasPrefix(p, "anvandare") || strings.HasPrefix(p, "grupper") {
			return []string{"Katalogens användare och grupper"}
		}
	}
	return out
}

func (f *fakeEngine) States(ids []string) map[string]plan.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]plan.Status{}
	for _, id := range ids {
		st := plan.Status{ID: id, Title: id, State: plan.Done}
		if id == f.fail {
			st.State, st.Error = plan.Failed, "gick inte"
		}
		out[id] = st
	}
	return out
}

func TestAvstamning(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	fe := &fakeEngine{}
	ms.eng, ms.poll = fe, time.Millisecond
	c1, err := ms.Sync(ctx, dirigentenForfattare)
	if err != nil {
		t.Fatal(err)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c1 {
		t.Fatal("den första commiten är inte avstämd")
	}

	// En kollega lägger till en användare och en DNS-post i filen.
	f, _ := ms.repo.Load(ctx, c1)
	f.Foretag.Namn = "Contoso Sverige AB"
	f.Grupper = []miljo.Grupp{{Namn: "ekonomi"}}
	f.Anvandare = []miljo.Anvandare{{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg", Grupper: []string{"ekonomi"}}}
	f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, _ := ms.repo.Commit(ctx, miljo.Gren, c1, b, miljo.Forfattare{Namn: "eva", Epost: "eva@x"}, "Bo och intranätet", time.Time{})

	// Innan avstämningen gör dirigenten en egen ändring: den läggs ovanpå
	// och skriver inte över kollegans.
	if _, err := ms.Sync(ctx, dirigentenForfattare); err != nil {
		t.Fatal(err)
	}
	if h, _ := ms.repo.Head(ctx, miljo.Gren); h != c2 {
		t.Fatal("synken gjorde en commit fast miljön inte ändrats")
	}

	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c2 {
		t.Fatal("avstämningen flyttade inte markeringen")
	}
	if len(fe.changes) != 1 {
		t.Fatalf("ändringar = %v", fe.changes)
	}
	ch := fe.changes[0]
	if ch.Answers["foretag.namn"] != "Contoso Sverige AB" || len(ch.Answers) != 1 {
		t.Errorf("svar = %v", ch.Answers)
	}
	if !slices.Contains(ch.Paths, "anvandare.bo") || !slices.Contains(ch.Paths, "dns.poster.intranat A 10.20.0.50") {
		t.Errorf("sökvägar = %v", ch.Paths)
	}
	list := ms.avst.snapshot()
	if len(list) != 1 || list[0].Tillstand != avstKlar || list[0].Forfattare != "eva" || strings.Join(list[0].Steg, ",") != "anvandare,dns" {
		t.Fatalf("avstämningar = %+v", list)
	}

	// Domänen kan inte ändras i drift: avstämningen avvisas och markeringen
	// står kvar.
	f.Foretag.Doman = "fabrikam.se"
	b, _ = f.Marshal()
	c3, _ := ms.repo.Commit(ctx, miljo.Gren, c2, b, miljo.Forfattare{Namn: "eva", Epost: "eva@x"}, "Ny domän", time.Time{})
	ms.reconcileOnce(ctx)
	ms.reconcileOnce(ctx) // larmar inte två gånger
	list = ms.avst.snapshot()
	if len(list) != 2 || list[0].Commit != c3 || list[0].Tillstand != avstAvvisad || !strings.Contains(list[0].Fel, "foretag.doman") {
		t.Fatalf("avstämningar = %+v", list)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c2 {
		t.Fatal("en avvisad version blev avstämd")
	}

	// Backa till c2 ger en ny commit som stäms av.
	c4, err := ms.backa(ctx, c2, ms.author("anna@contoso.se"))
	if err != nil {
		t.Fatal(err)
	}
	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c4 {
		t.Fatal("backningen stämdes inte av")
	}
	if log, _ := ms.repo.Log(ctx, miljo.Gren, 1); !strings.HasPrefix(log[0].Rubrik, "Backa till "+c2[:12]) || log[0].Forfattare != "anna" {
		t.Errorf("commit = %+v", log[0])
	}
}

func TestAvstamningMisslyckatSteg(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	fe := &fakeEngine{fail: "dns"}
	ms.eng, ms.poll = fe, time.Millisecond
	c1, _ := ms.Sync(ctx, dirigentenForfattare)
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, _ := ms.repo.Commit(ctx, miljo.Gren, c1, b, dirigentenForfattare, "DNS", time.Time{})
	done := make(chan struct{})
	go func() { ms.reconcileOnce(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l := ms.avst.snapshot(); len(l) == 1 && l[0].Tillstand == avstMisslyckad {
			if !strings.Contains(l[0].Fel, "dns: gick inte") {
				t.Errorf("fel = %q", l[0].Fel)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("avstämningen misslyckades aldrig: %+v", ms.avst.snapshot())
		}
		time.Sleep(time.Millisecond)
	}
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c1 {
		t.Fatal("senast avstämd flyttades trots fel")
	}
	// Steget körs om och lyckas: avstämningen blir klar.
	fe.mu.Lock()
	fe.fail = ""
	fe.mu.Unlock()
	<-done
	if last, _ := ms.repo.Head(ctx, miljo.Avstamd); last != c2 {
		t.Fatal("avstämningen blev inte klar efter omkörningen")
	}
}

func TestApplyDirectory(t *testing.T) {
	ctx := context.Background()
	d := newFakeDirectory()
	_, _ = d.PutUser(ctx, ldap.User{UID: "anna", GivenName: "Anna", Surname: "A", DisplayName: "Anna A", PasswordHash: "x"})
	_, _ = d.PutUser(ctx, ldap.User{UID: "gammal", GivenName: "G", Surname: "G"})
	_, _ = d.PutGroup(ctx, ldap.Group{CN: "gammal", Members: []string{"gammal"}})
	f, err := miljo.Parse([]byte(`version: 1
foretag: {}
grupper: [{namn: ekonomi}]
anvandare:
  - {anvandarnamn: anna, fornamn: Anna, efternamn: A, grupper: [ekonomi]}
  - {anvandarnamn: bo, fornamn: Bo, efternamn: Berg, epost: bo@contoso.se}
`))
	if err != nil {
		t.Fatal(err)
	}
	users, _ := d.Users(ctx)
	groups, _ := d.Groups(ctx)
	n, err := applyDirectory(ctx, d, f, users, groups)
	if err != nil {
		t.Fatal(err)
	}
	// bo läggs till, ekonomi skapas, gammal (användare och grupp) tas bort.
	// anna är oförändrad och skrivs inte om.
	if n != 4 {
		t.Errorf("%d ändringar", n)
	}
	if d.users["anna"].PasswordHash != "x" || d.users["bo"].Mail != "bo@contoso.se" || d.users["gammal"].UID != "" {
		t.Errorf("användare = %+v", d.users)
	}
	if g := d.groups["ekonomi"]; strings.Join(g.Members, ",") != "anna" || d.groups["gammal"].CN != "" {
		t.Errorf("grupper = %+v", d.groups)
	}
	users, _ = d.Users(ctx)
	groups, _ = d.Groups(ctx)
	if n, _ := applyDirectory(ctx, d, f, users, groups); n != 0 {
		t.Errorf("andra gången %d ändringar", n)
	}
}
