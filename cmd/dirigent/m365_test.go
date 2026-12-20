package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/m365/m365test"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

type fakeDir struct {
	useradmin.Directory
	users  []ldap.User
	groups []ldap.Group
}

func (d *fakeDir) Users(context.Context) ([]ldap.User, error)   { return d.users, nil }
func (d *fakeDir) Groups(context.Context) ([]ldap.Group, error) { return d.groups, nil }

func m365TestEnv(t *testing.T, tenant *m365test.Tenant, dir *fakeDir) *Env {
	t.Helper()
	state := t.TempDir()
	sec, err := openSecrets(state)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := openM365(state)
	if err != nil {
		t.Fatal(err)
	}
	return &Env{StateDir: state, Secrets: sec, M365: &m365Env{
		Store: ms, Login: tenant.URL(), Graph: tenant.URL() + "/v1.0", HTTP: tenant.HTTP(),
		Sleep:     func(context.Context, time.Duration) error { return nil },
		Directory: func() (useradmin.Directory, error) { return dir, nil },
	}}
}

// answerAll svarar på planens frågor allteftersom de ställs.
func answerAll(t *testing.T, e *plan.Engine, answers map[string]string) {
	events, stop := e.Subscribe()
	t.Cleanup(stop)
	go func() {
		for ev := range events {
			if q := ev.Step.Question; q != nil {
				if v, ok := answers[q.ID]; ok {
					if err := e.Answer(q.ID, v); err != nil {
						t.Errorf("svar på %s: %v", q.ID, err)
					}
				}
			}
		}
	}()
}

func TestM365SetupStep(t *testing.T) {
	tenant := m365test.New(t)
	tenant.PendingPolls = 2
	env := m365TestEnv(t, tenant, &fakeDir{})
	steps := Steps(env)
	var picked []plan.Step
	for _, s := range steps {
		if s.ID == "foretag" || s.ID == "m365" {
			picked = append(picked, s)
		}
	}
	e, err := plan.New(picked, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answerAll(t, e, map[string]string{
		"foretag.namn": "Contoso", "foretag.doman": "contoso.se",
		"m365.val": "Ja", "m365.tenant": "Contoso.onmicrosoft.com",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err, e.Snapshot())
	}
	st := env.M365.Store.get()
	if st.Tenant != "contoso.onmicrosoft.com" || st.ClientID == "" || st.AdminID != "admin-id" || st.Login != nil || !st.Enabled {
		t.Fatalf("tillstånd %+v", st)
	}
	if env.Secrets.value(m365Secret) == "" {
		t.Fatal("klienthemligheten sparades inte")
	}
	if c, err := env.m365Client(); err != nil {
		t.Fatal(err)
	} else if err := m365.WaitReady(ctx, c, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestM365NotChosen(t *testing.T) {
	env := m365TestEnv(t, m365test.New(t), &fakeDir{})
	var picked []plan.Step
	for _, s := range Steps(env) {
		if s.ID == "foretag" || s.ID == "m365" {
			picked = append(picked, s)
		}
	}
	e, err := plan.New(picked, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answerAll(t, e, map[string]string{"foretag.namn": "Contoso", "foretag.doman": "contoso.se", "m365.val": "Nej"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if env.M365.Store.get().Enabled || env.m365Records() != nil {
		t.Fatal("M365 är påslaget fast teknikern svarade nej")
	}
}

// Microsofts poster måste gå att lägga i den interna DNS:en.
func TestM365RecordsInInternalDNS(t *testing.T) {
	var recs []dns.Record
	for _, r := range []m365.DNSRecord{
		{Name: "contoso.se", Type: "MX", Value: "0 contoso-se.mail.protection.outlook.com.", TTL: 3600},
		{Name: "contoso.se", Type: "TXT", Value: "v=spf1 include:spf.protection.outlook.com -all", TTL: 3600},
		{Name: "autodiscover.contoso.se", Type: "CNAME", Value: "autodiscover.outlook.com.", TTL: 3600},
		{Name: "_sip._tls.contoso.se", Type: "SRV", Value: "100 1 443 sipdir.online.lync.com.", TTL: 3600},
	} {
		recs = append(recs, dns.Record{Name: r.Name + ".", Type: r.Type, Value: r.Value, TTL: uint32(r.TTL)})
	}
	recs = append(recs, dns.Record{Name: "gw", Type: "A", Value: "10.20.0.1"})
	if _, err := dns.New(dns.Config{Zones: []dns.Zone{{Name: "contoso.se", Records: recs}}}); err != nil {
		t.Fatal(err)
	}
}

func TestM365SyncAndAPI(t *testing.T) {
	tenant := m365test.New(t)
	dir := &fakeDir{
		users: []ldap.User{
			{UID: "anna", GivenName: "Anna", Surname: "Ek"},
			{UID: "bo", GivenName: "Bo", Surname: "Lind"},
			{UID: "admin", GivenName: "Admin"},
		},
		groups: []ldap.Group{{CN: "ekonomi", Members: []string{"anna"}}, {CN: adminGroup, Members: []string{"admin"}}},
	}
	env := m365TestEnv(t, tenant, dir)
	ctx := context.Background()

	// Som efter m365- och domänstegen.
	admin := tenant.Client()
	setup, err := m365.CreateApp(ctx, admin, m365AppName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Secrets.set(m365Secret, setup.App.Secret); err != nil {
		t.Fatal(err)
	}
	if err := env.M365.Store.update(func(s *m365State) {
		*s = m365State{Enabled: true, Tenant: "contoso.onmicrosoft.com", TenantID: setup.App.TenantID, ClientID: setup.App.ClientID,
			AdminID: setup.AdminID, Company: "Contoso", Domain: "contoso.se", Verified: true, SKU: "sku-bp", UsageLocation: "SE",
			Records: []m365.DNSRecord{{Name: "contoso.se", Type: "MX", Value: "0 contoso-se.mail.protection.outlook.com."}}}
	}); err != nil {
		t.Fatal(err)
	}
	if recs := env.m365Records(); len(recs) != 1 {
		t.Fatalf("DNS-poster %v", recs)
	}

	h := env.m365API()
	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest("POST", "/api/m365/synk", nil))
	if post.Code != http.StatusAccepted {
		t.Fatalf("synk: %d %s", post.Code, post.Body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for env.M365.Store.get().Syncing {
		if time.Now().After(deadline) {
			t.Fatal("synken blev aldrig klar")
		}
		time.Sleep(10 * time.Millisecond)
	}

	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/api/m365", nil))
	var body struct {
		SyncError string `json:"syncError"`
		Users     []struct {
			UID      string `json:"uid"`
			Action   string `json:"action"`
			Password string `json:"password"`
			Licensed bool   `json:"licensed"`
		} `json:"users"`
		Teams []m365.TeamResult `json:"teams"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.SyncError != "" || len(body.Users) != 3 || len(body.Teams) != 2 {
		t.Fatalf("svar %s", get.Body)
	}
	for _, u := range body.Users {
		if u.Action != m365.Created || len(u.Password) < 12 || !strings.ContainsAny(u.Password, "0123456789") || !u.Licensed {
			t.Fatalf("användare %+v", u)
		}
	}
	if body.Teams[0].Name != "Contoso" || body.Teams[1].Name != "ekonomi" {
		t.Fatalf("team %+v", body.Teams)
	}
	if strings.Contains(get.Body.String(), setup.App.Secret) {
		t.Fatal("klienthemligheten syns i API:t")
	}

	// En användare försvinner ur katalogen: kontot lämnas, men syns.
	dir.users = dir.users[:2]
	if _, err := env.m365SyncUsers(ctx, func(float64, string) {}); err != nil {
		t.Fatal(err)
	}
	us := env.M365.Store.get().Users
	if len(us) != 3 || us[2].UID != "admin" || us[2].Action != "finns inte i katalogen" {
		t.Fatalf("användare %+v", us)
	}
}
