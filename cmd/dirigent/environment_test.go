package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// fakeDirectory is a directory in memory.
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

// miljoEnv is a conductor with answers, a directory and an environment repo.
func miljoEnv(t *testing.T) (*Env, *envStore, *fakeDirectory, map[string]string) {
	t.Helper()
	answers := map[string]string{"company.name": "Contoso AB", "company.domain": "contoso.se", "host.code": "123456"}
	dir := newFakeDirectory()
	env := &Env{StateDir: t.TempDir(), Directory: &directory{fake: dir}, Plan: &fakePlan{answers: answers,
		// The steps the deviation checks need have run; the VPN has not.
		done: map[string]bool{"anvandare": true, "router": true, "dns": true}}}
	ms, err := openEnv(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Env = ms
	return env, ms, dir, answers
}

func TestMiljoSync(t *testing.T) {
	ctx := context.Background()
	_, ms, dir, answers := miljoEnv(t)
	_, _ = dir.PutGroup(ctx, ldap.Group{CN: "ekonomi", Members: []string{"anna"}})
	_, _ = dir.PutUser(ctx, ldap.User{UID: "anna", GivenName: "Anna", Surname: "Andersson", Mail: "anna@contoso.se", PasswordHash: "hemligt"})

	c1, err := ms.Sync(ctx, conductorAuthor)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ms.repo.Load(ctx, c1)
	if err != nil {
		t.Fatal(err)
	}
	if f.Company.Domain != "contoso.se" || len(f.Users) != 1 || f.Users[0].Groups[0] != "ekonomi" {
		t.Fatalf("file = %+v", f)
	}
	b, _ := ms.repo.Read(ctx, c1)
	for _, s := range []string{"hemligt", "123456"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%q is in the file:\n%s", s, b)
		}
	}

	// Nothing changed: no new commit.
	if c, _ := ms.Sync(ctx, conductorAuthor); c != c1 {
		t.Error("a commit without changes")
	}

	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo", GivenName: "Bo", Surname: "Berg"})
	g := dir.groups["ekonomi"]
	g.Members = append(g.Members, "bo")
	dir.groups["ekonomi"] = g
	if _, err := ms.Sync(ctx, ms.author("eva@contoso.se")); err != nil {
		t.Fatal(err)
	}
	answers["company.name"] = "Contoso Sverige AB"
	if _, err := ms.Sync(ctx, ms.author("technician at the conductor")); err != nil {
		t.Fatal(err)
	}
	log, _ := ms.repo.Log(ctx, company.Branch, 10)
	if len(log) != 3 {
		t.Fatalf("log = %+v", log)
	}
	if log[1].Author != "eva" || log[1].Email != "eva@contoso.se" || log[1].Subject != "Add the user bo to ekonomi" {
		t.Errorf("commit = %+v", log[1])
	}
	if log[0].Author != "technician at the conductor" || log[0].Email != "technician.at.the.conductor@contoso.se" ||
		log[0].Subject != `Change company.name from "Contoso AB" to "Contoso Sverige AB"` {
		t.Errorf("commit = %+v", log[0])
	}
	if log[2].Author != "Conductor" {
		t.Errorf("first commit = %+v", log[2])
	}
}

// Custom DNS records exist only in the file and must not disappear when the conductor's
// state is written there.
func TestMiljoSyncBehallerDetSomBaraFinnsIFilen(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	c1, _ := ms.Sync(ctx, conductorAuthor)
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Records = []company.DNSPost{{Name: "intranat", Type: "A", Value: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, err := ms.repo.Commit(ctx, company.Branch, c1, b, company.Author{Name: "anna", Email: "a@x"}, "DNS", ms.now())
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := ms.Sync(ctx, conductorAuthor); c != c2 {
		t.Fatal("the sync changed the file")
	}
}

func TestMiljoMiddleware(t *testing.T) {
	ctx := context.Background()
	_, ms, dir, _ := miljoEnv(t)
	if _, err := ms.Sync(ctx, conductorAuthor); err != nil {
		t.Fatal(err)
	}
	h := ms.middleware(func(*http.Request) string { return "anna@contoso.se" }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/fel" {
			_, _ = dir.PutUser(ctx, ldap.User{UID: "nej", GivenName: "N", Surname: "N"})
			http.Error(w, "nej", http.StatusBadRequest)
			return
		}
		_, _ = dir.PutUser(ctx, ldap.User{UID: path.Base(r.URL.Path), GivenName: "B", Surname: "B"})
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, p := range []string{"/api/fel", "/api/network/settings/nat", "/api/katalog/users/bo"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, p, nil))
	}
	log, _ := ms.repo.Log(ctx, company.Branch, 10)
	if len(log) != 2 {
		t.Fatalf("log = %+v", log)
	}
	// The failed call made no commit, and the network settings leave it to the
	// plan; the next one included everything.
	if log[0].Author != "anna" || !strings.Contains(log[0].Message, "Add the user bo") {
		t.Errorf("commit = %+v", log[0])
	}

	rec := httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "" }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/miljo/historik/"+log[0].Hash[:12], nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "+  - username: bo") {
		t.Errorf("diff: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	ms.api(func(*http.Request) string { return "" }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/miljo/historik/HEAD", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid commit gave %d", rec.Code)
	}
}
