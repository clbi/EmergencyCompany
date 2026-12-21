package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor/dirfile"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// With the conductor's real plan a changed user only runs the steps for the
// users, and a changed DNS record only the DNS step.
func TestAvstamningBerordaStegIPlanen(t *testing.T) {
	env := &Env{StateDir: t.TempDir()}
	eng, err := plan.New(Steps(env), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := company.Parse([]byte("version: 1\nforetag: {namn: Contoso, doman: contoso.se}\n"))
	for _, tc := range []struct {
		namn  string
		andra func(f *company.Description)
		want  string
	}{
		{"användare", func(f *company.Description) {
			f.Groups = []company.Group{{Name: "ekonomi"}}
			f.Users = []company.User{{Username: "bo", GivenName: "Bo", Surname: "Berg", Groups: []string{"ekonomi"}}}
		}, "anvandare"},
		{"dns-post", func(f *company.Description) {
			f.DNS.Records = []company.DNSPost{{Name: "intranat", Type: "A", Value: "10.20.0.50"}}
		}, "dns"},
		{"brandvägg", func(f *company.Description) { f.Firewall.Open = []company.Port{{Proto: "tcp", Port: 443}} }, "router"},
	} {
		t.Run(tc.namn, func(t *testing.T) {
			cur := old.Copy()
			tc.andra(cur)
			got := eng.Affected(change(old, cur, company.Diff(old, cur)))
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("affected steps = %v, want %s", got, tc.want)
			}
		})
	}
}

// fakeEngine is the plan engine for the reconciliation: the steps finish right away.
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
			return []string{"The directory's users and groups"}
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
			st.State, st.Error = plan.Failed, "did not work"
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
	c1, err := ms.Sync(ctx, conductorAuthor)
	if err != nil {
		t.Fatal(err)
	}
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c1 {
		t.Fatal("the first commit is not reconciled")
	}

	// A colleague adds a user and a DNS record to the file.
	f, _ := ms.repo.Load(ctx, c1)
	f.Company.Name = "Contoso Sverige AB"
	f.Groups = []company.Group{{Name: "ekonomi"}}
	f.Users = []company.User{{Username: "bo", GivenName: "Bo", Surname: "Berg", Groups: []string{"ekonomi"}}}
	f.DNS.Records = []company.DNSPost{{Name: "intranat", Type: "A", Value: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, _ := ms.repo.Commit(ctx, company.Branch, c1, b, company.Author{Name: "eva", Email: "eva@x"}, "Bo and the intranet", time.Time{})

	// Before the reconciliation the conductor makes its own change: it is put on
	// top and does not overwrite the colleague's.
	if _, err := ms.Sync(ctx, conductorAuthor); err != nil {
		t.Fatal(err)
	}
	if h, _ := ms.repo.Head(ctx, company.Branch); h != c2 {
		t.Fatal("the sync made a commit although the environment did not change")
	}

	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c2 {
		t.Fatal("the reconciliation did not move the marker")
	}
	if len(fe.changes) != 1 {
		t.Fatalf("changes = %v", fe.changes)
	}
	ch := fe.changes[0]
	if ch.Answers["foretag.namn"] != "Contoso Sverige AB" || len(ch.Answers) != 1 {
		t.Errorf("svar = %v", ch.Answers)
	}
	if !slices.Contains(ch.Paths, "anvandare.bo") || !slices.Contains(ch.Paths, "dns.poster.intranat A 10.20.0.50") {
		t.Errorf("paths = %v", ch.Paths)
	}
	list := ms.recon.snapshot()
	if len(list) != 1 || list[0].State != reconDone || list[0].Author != "eva" || strings.Join(list[0].Steps, ",") != "anvandare,dns" {
		t.Fatalf("reconciliations = %+v", list)
	}

	// The domain cannot be changed in production: the reconciliation is rejected
	// and the marker stays.
	f.Company.Domain = "fabrikam.se"
	b, _ = f.Marshal()
	c3, _ := ms.repo.Commit(ctx, company.Branch, c2, b, company.Author{Name: "eva", Email: "eva@x"}, "New domain", time.Time{})
	ms.reconcileOnce(ctx)
	ms.reconcileOnce(ctx) // does not alert twice
	list = ms.recon.snapshot()
	if len(list) != 2 || list[0].Commit != c3 || list[0].State != reconRejected || !strings.Contains(list[0].Errors, "foretag.doman") {
		t.Fatalf("reconciliations = %+v", list)
	}
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c2 {
		t.Fatal("a rejected version was reconciled")
	}

	// Reverting to c2 gives a new commit that is reconciled.
	c4, err := ms.revert(ctx, c2, ms.author("anna@contoso.se"))
	if err != nil {
		t.Fatal(err)
	}
	ms.reconcileOnce(ctx)
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c4 {
		t.Fatal("the revert was not reconciled")
	}
	if log, _ := ms.repo.Log(ctx, company.Branch, 1); !strings.HasPrefix(log[0].Subject, "Go back to "+c2[:12]) || log[0].Author != "anna" {
		t.Errorf("commit = %+v", log[0])
	}
}

func TestAvstamningMisslyckatSteg(t *testing.T) {
	ctx := context.Background()
	_, ms, _, _ := miljoEnv(t)
	fe := &fakeEngine{fail: "dns"}
	ms.eng, ms.poll = fe, time.Millisecond
	c1, _ := ms.Sync(ctx, conductorAuthor)
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Records = []company.DNSPost{{Name: "intranat", Type: "A", Value: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, _ := ms.repo.Commit(ctx, company.Branch, c1, b, conductorAuthor, "DNS", time.Time{})
	done := make(chan struct{})
	go func() { ms.reconcileOnce(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l := ms.recon.snapshot(); len(l) == 1 && l[0].State == reconFailed {
			if !strings.Contains(l[0].Errors, "dns: did not work") {
				t.Errorf("error = %q", l[0].Errors)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the reconciliation never failed: %+v", ms.recon.snapshot())
		}
		time.Sleep(time.Millisecond)
	}
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c1 {
		t.Fatal("last reconciled moved despite the error")
	}
	// The step reruns and succeeds: the reconciliation is done.
	fe.mu.Lock()
	fe.fail = ""
	fe.mu.Unlock()
	<-done
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c2 {
		t.Fatal("the reconciliation was not done after the rerun")
	}
}

func TestApplyDirectory(t *testing.T) {
	ctx := context.Background()
	d := newFakeDirectory()
	_, _ = d.PutUser(ctx, ldap.User{UID: "anna", GivenName: "Anna", Surname: "A", DisplayName: "Anna A", PasswordHash: "x"})
	_, _ = d.PutUser(ctx, ldap.User{UID: "gammal", GivenName: "G", Surname: "G"})
	_, _ = d.PutGroup(ctx, ldap.Group{CN: "gammal", Members: []string{"gammal"}})
	f, err := company.Parse([]byte(`version: 1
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
	n, err := dirfile.Apply(ctx, d, f, users, groups)
	if err != nil {
		t.Fatal(err)
	}
	// bo is added, ekonomi is created, gammal (user and group) is removed.
	// anna is unchanged and not rewritten.
	if n != 4 {
		t.Errorf("%d changes", n)
	}
	if d.users["anna"].PasswordHash != "x" || d.users["bo"].Mail != "bo@contoso.se" || d.users["gammal"].UID != "" {
		t.Errorf("users = %+v", d.users)
	}
	if g := d.groups["ekonomi"]; strings.Join(g.Members, ",") != "anna" || d.groups["gammal"].CN != "" {
		t.Errorf("grupper = %+v", d.groups)
	}
	users, _ = d.Users(ctx)
	groups, _ = d.Groups(ctx)
	if n, _ := dirfile.Apply(ctx, d, f, users, groups); n != 0 {
		t.Errorf("the second time %d changes", n)
	}
}

// While a change on main is being reconciled the plan deploys more services.
// Each one changes the same item in the file, the host's list of services, and
// must not clash with what the conductor wrote for the one before.
func TestSyncPlanDuringReconciliation(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.AddInProcess("vard1", http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	env.Hosts = reg
	c1, err := ms.Sync(ctx, conductorAuthor)
	if err != nil {
		t.Fatal(err)
	}

	// A colleague adds a DNS record, which is not reconciled yet.
	f, _ := ms.repo.Load(ctx, c1)
	f.DNS.Records = []company.DNSPost{{Name: "www", Type: "A", Value: "10.20.0.50"}}
	b, _ := f.Marshal()
	c2, err := ms.repo.Commit(ctx, company.Branch, c1, b, company.Author{Name: "eva", Email: "eva@x"}, "www", time.Time{})
	if err != nil {
		t.Fatal(err)
	}

	for _, w := range []string{"pki", "idp", "valv"} {
		if err := env.updatePlacements(func(p *placements) { p.Deployed[w] = "vard1" }); err != nil {
			t.Fatal(err)
		}
		if _, err := ms.SyncPlan(ctx); err != nil {
			t.Fatalf("after %s: %v", w, err)
		}
	}
	cur, head, err := ms.current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cur.Hosts[0].Services, ","); got != "idp,pki,valv" || len(cur.DNS.Records) != 1 {
		t.Fatalf("services = %s, DNS records = %v", got, cur.DNS.Records)
	}
	// Nothing changed: no new commit.
	if c, err := ms.SyncPlan(ctx); err != nil || c != head {
		t.Fatalf("a commit without changes: %s, %v", c, err)
	}

	// Once main is reconciled the state is compared with main again.
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c1 {
		t.Fatalf("reconciled = %s, want %s (%s is not reconciled)", last, c1, c2)
	}
	if err := ms.repo.SetRef(ctx, company.Reconciled, head); err != nil {
		t.Fatal(err)
	}
	if err := env.updatePlacements(func(p *placements) { p.Deployed["socd"] = "vard1" }); err != nil {
		t.Fatal(err)
	}
	c, err := ms.SyncPlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if last, _ := ms.repo.Head(ctx, company.Reconciled); last != c {
		t.Fatal("the plan's own change on a reconciled main was not marked reconciled")
	}
}
