package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/clbi/emergencycompany/internal/miljo"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// fakeDirectory är en katalog i minnet.
type fakeDirectory struct {
	mu     sync.Mutex
	users  map[string]ldap.User
	groups map[string]ldap.Group
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{users: map[string]ldap.User{}, groups: map[string]ldap.Group{}}
}

func (d *fakeDirectory) Users(context.Context) ([]ldap.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []ldap.User
	for _, u := range d.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b ldap.User) int { return strings.Compare(a.UID, b.UID) })
	return out, nil
}

func (d *fakeDirectory) PutUser(_ context.Context, u ldap.User) (ldap.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users[u.UID] = u
	return u, nil
}

func (d *fakeDirectory) SetPassword(context.Context, string, string) error { return nil }

func (d *fakeDirectory) DeleteUser(_ context.Context, uid string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.users, uid)
	for k, g := range d.groups {
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == uid })
		d.groups[k] = g
	}
	return nil
}

func (d *fakeDirectory) Groups(context.Context) ([]ldap.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []ldap.Group
	for _, g := range d.groups {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b ldap.Group) int { return strings.Compare(a.CN, b.CN) })
	return out, nil
}

func (d *fakeDirectory) PutGroup(_ context.Context, g ldap.Group) (ldap.Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups[g.CN] = g
	return g, nil
}

func (d *fakeDirectory) DeleteGroup(_ context.Context, cn string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.groups, cn)
	return nil
}

// miljoEnv är en dirigent med svar, en katalog och ett miljörepo.
func miljoEnv(t *testing.T) (*Env, *miljoStore, *fakeDirectory, map[string]string) {
	t.Helper()
	answers := map[string]string{"foretag.namn": "Contoso AB", "foretag.doman": "contoso.se", "vard.kod": "123456"}
	var mu sync.Mutex
	dir := newFakeDirectory()
	env := &Env{StateDir: t.TempDir(), Katalog: &katalog{fake: dir}}
	env.Answers = func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]string{}
		for k, v := range answers {
			out[k] = v
		}
		return out
	}
	ms, err := openMiljo(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Miljo = ms
	return env, ms, dir, answers
}

func TestMiljoSync(t *testing.T) {
	ctx := context.Background()
	_, ms, dir, answers := miljoEnv(t)
	_, _ = dir.PutGroup(ctx, ldap.Group{CN: "ekonomi", Members: []string{"anna"}})
	_, _ = dir.PutUser(ctx, ldap.User{UID: "anna", GivenName: "Anna", Surname: "Andersson", Mail: "anna@contoso.se", PasswordHash: "hemligt"})

	c1, err := ms.Sync(ctx, dirigentenForfattare)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ms.repo.Load(ctx, c1)
	if err != nil {
		t.Fatal(err)
	}
	if f.Foretag.Doman != "contoso.se" || len(f.Anvandare) != 1 || f.Anvandare[0].Grupper[0] != "ekonomi" {
		t.Fatalf("filen = %+v", f)
	}
	b, _ := ms.repo.Read(ctx, c1)
	for _, s := range []string{"hemligt", "123456"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%q står i filen:\n%s", s, b)
		}
	}

	// Inget ändrat: ingen ny commit.
	if c, _ := ms.Sync(ctx, dirigentenForfattare); c != c1 {
		t.Error("en commit utan ändringar")
	}

	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg"})
	g := dir.groups["ekonomi"]
	g.Members = append(g.Members, "bo")
	dir.groups["ekonomi"] = g
	if _, err := ms.Sync(ctx, ms.author("eva@contoso.se")); err != nil {
		t.Fatal(err)
	}
	answers["foretag.namn"] = "Contoso Sverige AB"
	if _, err := ms.Sync(ctx, ms.author("tekniker vid dirigenten")); err != nil {
		t.Fatal(err)
	}
	log, _ := ms.repo.Log(ctx, miljo.Gren, 10)
	if len(log) != 3 {
		t.Fatalf("log = %+v", log)
	}
	if log[1].Forfattare != "eva" || log[1].Epost != "eva@contoso.se" || log[1].Rubrik != "Lägg till användaren bo i ekonomi" {
		t.Errorf("commit = %+v", log[1])
	}
	if log[0].Forfattare != "tekniker vid dirigenten" || log[0].Epost != "tekniker.vid.dirigenten@contoso.se" ||
		log[0].Rubrik != `Ändra foretag.namn från "Contoso AB" till "Contoso Sverige AB"` {
		t.Errorf("commit = %+v", log[0])
	}
	if log[2].Forfattare != "Dirigenten" {
		t.Errorf("första commiten = %+v", log[2])
	}
}

// Egna DNS-poster finns bara i filen och ska inte försvinna när dirigentens
// tillstånd skrivs dit.
func TestMiljoSyncBehallerDetSomBaraFinnsIFilen(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	c1, _ := ms.Sync(ctx, dirigentenForfattare)
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Poster = []miljo.DNSPost{{Namn: "intranat", Typ: "A", Varde: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, err := ms.repo.Commit(ctx, miljo.Gren, c1, b, miljo.Forfattare{Namn: "anna", Epost: "a@x"}, "DNS", ms.now())
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := ms.Sync(ctx, dirigentenForfattare); c != c2 {
		t.Fatal("synken ändrade filen")
	}
}

func TestMiljoMiddleware(t *testing.T) {
	ctx := context.Background()
	_, ms, dir, _ := miljoEnv(t)
	if _, err := ms.Sync(ctx, dirigentenForfattare); err != nil {
		t.Fatal(err)
	}
	h := ms.middleware(func(*http.Request) string { return "anna@contoso.se" }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/fel" {
			_, _ = dir.PutUser(ctx, ldap.User{UID: "nej", GivenName: "N", Surname: "N"})
			http.Error(w, "nej", http.StatusBadRequest)
			return
		}
		_, _ = dir.PutUser(ctx, ldap.User{UID: strings.TrimPrefix(r.URL.Path, "/api/katalog/users/"), GivenName: "B", Surname: "B"})
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, p := range []string{"/api/fel", "/api/katalog/users/bo"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, p, nil))
	}
	log, _ := ms.repo.Log(ctx, miljo.Gren, 10)
	if len(log) != 2 {
		t.Fatalf("log = %+v", log)
	}
	// Det misslyckade anropet gjorde ingen commit; nästa tog med båda.
	if log[0].Forfattare != "anna" || !strings.Contains(log[0].Meddelande, "Lägg till användaren bo") {
		t.Errorf("commit = %+v", log[0])
	}

	rec := httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "" }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/miljo/historik/"+log[0].Hash[:12], nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "+  - anvandarnamn: bo") {
		t.Errorf("diff: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "" }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/miljo/historik/HEAD", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("ogiltig commit gav %d", rec.Code)
	}
}
