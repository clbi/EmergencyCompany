package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/m365/m365test"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/idp"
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
	ms, err := m365tenant.OpenStore(state)
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{StateDir: state, Secrets: sec, M365: &m365tenant.Capability{
		Store: ms, Login: tenant.URL(), Graph: tenant.URL() + "/v1.0", HTTP: tenant.HTTP(),
		Sleep:     func(context.Context, time.Duration) error { return nil },
		Directory: func() (useradmin.Directory, error) { return dir, nil },
	}}
	env.M365.Deps = capabilityDeps{env}
	return env
}

// pickSteps picks out the steps ids and removes dependencies on steps that were not
// picked, for example the router.
func pickSteps(steps []plan.Step, ids ...string) []plan.Step {
	var out []plan.Step
	for _, s := range steps {
		if !slices.Contains(ids, s.ID) {
			continue
		}
		var deps []string
		for _, d := range s.DependsOn {
			if slices.Contains(ids, d) {
				deps = append(deps, d)
			}
		}
		s.DependsOn = deps
		out = append(out, s)
	}
	return out
}

// answerAll answers the plan's questions as they are asked.
func answerAll(t *testing.T, e *plan.Engine, answers map[string]string) {
	events, stop := e.Subscribe()
	t.Cleanup(stop)
	go func() {
		for ev := range events {
			if q := ev.Step.Question; q != nil {
				if v, ok := answers[q.ID]; ok {
					if err := e.Answer(q.ID, v); err != nil {
						t.Errorf("answer to %s: %v", q.ID, err)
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
	e, err := plan.New(pickSteps(Steps(env), "foretag", "m365val", "m365"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answerAll(t, e, map[string]string{
		"company.name": "Contoso", "company.domain": "contoso.se",
		"m365.choice": "Yes", "m365.tenant": "Contoso.onmicrosoft.com",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err, e.Snapshot())
	}
	st := env.M365.Store.Get()
	if st.Tenant != "contoso.onmicrosoft.com" || st.ClientID == "" || st.AdminID != "admin-id" || st.Login != nil || !st.Enabled {
		t.Fatalf("state %+v", st)
	}
	if env.Secrets.value(m365tenant.SecretName) == "" {
		t.Fatal("the client secret was not saved")
	}
	if c, err := env.M365.Client(); err != nil {
		t.Fatal(err)
	} else if err := m365.WaitReady(ctx, c, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestM365NotChosen(t *testing.T) {
	env := m365TestEnv(t, m365test.New(t), &fakeDir{})
	e, err := plan.New(pickSteps(Steps(env), "foretag", "m365val", "m365"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answerAll(t, e, map[string]string{"company.name": "Contoso", "company.domain": "contoso.se", "m365.choice": "No"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if env.M365.Store.Get().Enabled || env.M365.DNSRecords() != nil {
		t.Fatal("M365 is switched on although the technician answered no")
	}
}

// Microsoft's records must be possible to add to the internal DNS.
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
		groups: []ldap.Group{{CN: "ekonomi", Members: []string{"anna"}}, {CN: conductor.AdminGroup, Members: []string{"admin"}}},
	}
	env := m365TestEnv(t, tenant, dir)
	ctx := context.Background()

	// As after the m365 and domain steps.
	admin := tenant.Client()
	setup, err := m365.CreateApp(ctx, admin, m365tenant.AppName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Secrets.set(m365tenant.SecretName, setup.App.Secret); err != nil {
		t.Fatal(err)
	}
	if err := env.M365.Store.Update(func(s *m365tenant.State) {
		*s = m365tenant.State{Enabled: true, Tenant: "contoso.onmicrosoft.com", TenantID: setup.App.TenantID, ClientID: setup.App.ClientID,
			AdminID: setup.AdminID, Company: "Contoso", Domain: "contoso.se", Verified: true, SKU: "sku-bp", UsageLocation: "SE",
			Records: []m365.DNSRecord{{Name: "contoso.se", Type: "MX", Value: "0 contoso-se.mail.protection.outlook.com."}}}
	}); err != nil {
		t.Fatal(err)
	}
	if recs := env.M365.DNSRecords(); len(recs) != 1 {
		t.Fatalf("DNS-poster %v", recs)
	}

	h := env.M365.API()
	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest("POST", "/api/m365/synk", nil))
	if post.Code != http.StatusAccepted {
		t.Fatalf("synk: %d %s", post.Code, post.Body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for env.M365.Store.Get().Syncing {
		if time.Now().After(deadline) {
			t.Fatal("the sync never finished")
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
			t.Fatalf("users %+v", u)
		}
	}
	if body.Teams[0].Name != "Contoso" || body.Teams[1].Name != "ekonomi" {
		t.Fatalf("team %+v", body.Teams)
	}
	if strings.Contains(get.Body.String(), setup.App.Secret) {
		t.Fatal("the client secret is visible in the API")
	}

	// A user disappears from the directory: the account is left, but visible.
	dir.users = dir.users[:2]
	if _, err := env.M365.SyncUsers(ctx, func(float64, string) {}); err != nil {
		t.Fatal(err)
	}
	// A user disappears from the directory: the account is blocked and signed out,
	// but not removed until someone presses the button.
	us := env.M365.Store.Get().Users
	if len(us) != 3 || us[2].UID != "admin" || us[2].Action != m365.Blocked {
		t.Fatalf("users %+v", us)
	}
	adminID := us[2].ID
	if tenant.Users["admin@contoso.se"]["accountEnabled"] != false || !slices.Contains(tenant.Revoked, adminID) {
		t.Fatalf("admin is not blocked: %v %v", tenant.Users["admin@contoso.se"], tenant.Revoked)
	}
	del := httptest.NewRecorder()
	h.ServeHTTP(del, httptest.NewRequest("POST", "/api/m365/anvandare/anna/ta-bort", nil))
	if del.Code != http.StatusConflict {
		t.Fatalf("active user was removed: %d", del.Code)
	}
	del = httptest.NewRecorder()
	h.ServeHTTP(del, httptest.NewRequest("POST", "/api/m365/anvandare/admin/ta-bort", nil))
	if del.Code != http.StatusOK || tenant.Users["admin@contoso.se"] != nil || env.M365.Store.Get().Users[2].Action != m365.Deleted {
		t.Fatalf("ta bort: %d %s", del.Code, del.Body)
	}
	// Synced again: the removed one stays removed and is not blocked again.
	if _, err := env.M365.SyncUsers(ctx, func(float64, string) {}); err != nil {
		t.Fatal(err)
	}
	if us := env.M365.Store.Get().Users; us[2].Action != m365.Deleted || us[2].Error != "" {
		t.Fatalf("after a new sync: %+v", us[2])
	}
}

type idpDir struct{}

func (idpDir) Authenticate(string, string) (idp.Identity, error) {
	return idp.Identity{}, idp.ErrBadCredentials
}
func (idpDir) Lookup(string) (idp.Identity, error) { return idp.Identity{}, idp.ErrNoUser }

func TestM365PasskeyFederation(t *testing.T) {
	tenant := m365test.New(t)
	tenant.Domains["contoso.se"] = &m365.Domain{ID: "contoso.se", IsVerified: true}
	env := m365TestEnv(t, tenant, &fakeDir{})
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	srv, err := idp.NewServer(idp.Config{Issuer: ts.URL, SAML: []idp.SAMLServiceProvider{idp.EntraServiceProvider("contoso.se")}}, idpDir{}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()
	env.M365.IdP = func() (string, *http.Client, error) { return ts.URL, ts.Client(), nil }

	ctx := context.Background()
	setup, err := m365.CreateApp(ctx, tenant.Client(), m365tenant.AppName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Secrets.set(m365tenant.SecretName, setup.App.Secret); err != nil {
		t.Fatal(err)
	}
	run := func(passkey bool) {
		t.Helper()
		if err := env.M365.Store.Update(func(s *m365tenant.State) {
			*s = m365tenant.State{Enabled: true, TenantID: setup.App.TenantID, ClientID: setup.App.ClientID, Company: "Contoso",
				Domain: "contoso.se", Verified: true, Passkey: passkey}
		}); err != nil {
			t.Fatal(err)
		}
		noop := func(context.Context, *plan.StepContext) error { return nil }
		var steps []plan.Step
		for _, s := range Steps(env) {
			if s.ID == "m365passkey" {
				steps = append(steps, s)
			}
		}
		steps = append(steps, plan.Step{ID: "m365anvandare", Run: noop}, plan.Step{ID: "idp", Run: noop})
		e, err := plan.New(steps, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		answerAll(t, e, map[string]string{"m365.choice": "Yes"})
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := e.Run(rctx); err != nil {
			t.Fatal(err, e.Snapshot())
		}
	}

	run(true)
	fed := tenant.Federation["contoso.se"]
	if fed == nil || fed["issuerUri"] != ts.URL+"/saml/metadata" || fed["passiveSignInUri"] != ts.URL+"/saml/sso" || fed["preferredAuthenticationProtocol"] != "saml" {
		t.Fatalf("federation %v", fed)
	}
	der, _ := base64.StdEncoding.DecodeString(fed["signingCertificate"].(string))
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("certifikat: %v", err)
	}
	if st := env.M365.Store.Get(); !st.Federated || st.IdP != ts.URL {
		t.Fatalf("state %+v", st)
	}

	// Svarar teknikern nej tas federationen bort.
	run(false)
	if tenant.Federation["contoso.se"] != nil || env.M365.Store.Get().Federated {
		t.Fatal("the federation was not removed")
	}
}

func TestM365StepsWaitForRouter(t *testing.T) {
	deps := map[string][]string{}
	for _, s := range Steps(&Env{}) {
		deps[s.ID] = s.DependsOn
	}
	if !slices.Equal(deps["m365val"], []string{"foretag"}) || !slices.Contains(deps["m365"], "router") {
		t.Fatalf("beroenden: m365val %v, m365 %v", deps["m365val"], deps["m365"])
	}
}

func TestM365WaitsForInternet(t *testing.T) {
	tenant := m365test.New(t)
	env := m365TestEnv(t, tenant, &fakeDir{})
	// No way out: the sign-in at Microsoft does not answer.
	env.M365.Login = "http://127.0.0.1:1"
	old := m365tenant.InternetWait
	m365tenant.InternetWait = 0
	t.Cleanup(func() { m365tenant.InternetWait = old })
	e, err := plan.New(pickSteps(Steps(env), "foretag", "m365val", "m365"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answerAll(t, e, map[string]string{"company.name": "Contoso", "company.domain": "contoso.se", "m365.choice": "Yes"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := e.Run(ctx); err == nil {
		t.Fatal("expected an error without internet")
	}
	for _, s := range e.Snapshot() {
		switch s.ID {
		case "m365val":
			if s.State != plan.Done {
				t.Errorf("the choice should be done: %+v", s)
			}
		case "m365":
			if s.State != plan.Failed || !strings.Contains(s.Error, "gateway") {
				t.Errorf("m365: %+v", s)
			}
		}
	}
	if !env.M365.Store.Get().Enabled {
		t.Error("the choice was not saved")
	}
}
