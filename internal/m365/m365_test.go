package m365_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/m365/m365test"
)

func noSleep(context.Context, time.Duration) error { return nil }

func TestTenantID(t *testing.T) {
	f := m365test.New(t)
	id, err := m365.TenantID(context.Background(), f.HTTP(), f.URL(), "contoso.onmicrosoft.com")
	if err != nil || id != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("m365.TenantID = %q, %v", id, err)
	}
	if _, err := m365.TenantID(context.Background(), f.HTTP(), f.URL(), "okand.onmicrosoft.com"); err == nil {
		t.Fatal("okänd tenant godtogs")
	}
	if m365.ValidTenantDomain("contoso.onmicrosoft.com") != nil || m365.ValidTenantDomain("contoso.se") == nil {
		t.Fatal("m365.ValidTenantDomain")
	}
}

func TestSetupWithDeviceLogin(t *testing.T) {
	f := m365test.New(t)
	f.PendingPolls = 2
	ctx := context.Background()
	dl, err := m365.StartDeviceLogin(ctx, f.HTTP(), f.URL(), "contoso.onmicrosoft.com", m365.PowerShellClientID, m365.SetupScopes)
	if err != nil {
		t.Fatal(err)
	}
	if dl.UserCode != "ABCD-EFGH" || dl.VerificationURI == "" {
		t.Fatalf("enhetskod %+v", dl)
	}
	tok, err := dl.Wait(ctx, noSleep)
	if err != nil || tok != "admin-token" {
		t.Fatalf("Wait = %q, %v", tok, err)
	}
	admin := f.Client()
	admin.Token = m365.StaticToken(tok)
	s, err := m365.CreateApp(ctx, admin, "EmergencyCompany")
	if err != nil {
		t.Fatal(err)
	}
	if s.AdminID != "admin-id" || s.App.TenantID == "" || s.App.ClientID == "" || s.App.Secret == "" {
		t.Fatalf("setup %+v", s)
	}
	if len(f.Assignments) != len(m365.AppPermissions) {
		t.Fatalf("%d behörigheter, vill ha %d", len(f.Assignments), len(m365.AppPermissions))
	}

	// En andra körning återanvänder appen och ger ingen behörighet två gånger.
	s2, err := m365.CreateApp(ctx, admin, "EmergencyCompany")
	if err != nil {
		t.Fatal(err)
	}
	if s2.App.ClientID != s.App.ClientID || len(f.Apps) != 1 || len(f.Assignments) != len(m365.AppPermissions) {
		t.Fatalf("andra körningen: app %s, %d appar, %d behörigheter", s2.App.ClientID, len(f.Apps), len(f.Assignments))
	}

	app := f.Client()
	app.Token = s2.App.TokenSource(f.HTTP(), f.URL())
	if err := m365.WaitReady(ctx, app, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Den gamla hemligheten är ersatt i den här falska tenanten.
	if _, err := s.App.TokenSource(f.HTTP(), f.URL())(ctx); err == nil {
		t.Fatal("gammal hemlighet godtogs")
	}
}

func TestDomain(t *testing.T) {
	f := m365test.New(t)
	c := f.Client()
	ctx := context.Background()
	d, err := c.EnsureDomain(ctx, "contoso.se")
	if err != nil || d.IsVerified {
		t.Fatalf("EnsureDomain = %+v, %v", d, err)
	}
	if _, err := c.EnsureDomain(ctx, "contoso.se"); err != nil || len(f.Domains) != 2 {
		t.Fatalf("andra EnsureDomain: %v, %d domäner", err, len(f.Domains))
	}
	rec, err := c.VerificationRecord(ctx, "contoso.se")
	if err != nil || rec != (m365.DNSRecord{Name: "contoso.se", Type: "TXT", Value: "MS=ms12345", TTL: 3600, Purpose: "Verifiering"}) {
		t.Fatalf("VerificationRecord = %+v, %v", rec, err)
	}
	if ok, err := c.VerifyDomain(ctx, "contoso.se"); ok || err != nil {
		t.Fatalf("VerifyDomain före posten = %v, %v", ok, err)
	}
	f.TXTVisible = true
	if ok, err := c.VerifyDomain(ctx, "contoso.se"); !ok || err != nil {
		t.Fatalf("VerifyDomain = %v, %v", ok, err)
	}
	if err := c.ConfigureDomain(ctx, "contoso.se"); err != nil {
		t.Fatal(err)
	}
	if !f.Domains["contoso.se"].IsDefault || len(f.Domains["contoso.se"].SupportedServices) != len(m365.DomainServices) {
		t.Fatalf("domänen %+v", f.Domains["contoso.se"])
	}
	rs, err := c.ServiceRecords(ctx, "contoso.se")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.String())
	}
	want := []string{
		"contoso.se MX 0 contoso-se.mail.protection.outlook.com.",
		"contoso.se TXT v=spf1 include:spf.protection.outlook.com -all",
		"autodiscover.contoso.se CNAME autodiscover.outlook.com.",
		"_sip._tls.contoso.se SRV 100 1 443 sipdir.online.lync.com.",
		"enterpriseregistration.contoso.se CNAME enterpriseregistration.windows.net.",
		"enterpriseenrollment.contoso.se CNAME enterpriseenrollment-s.manage.microsoft.com.",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ServiceRecords\n got %q\nwant %q", got, want)
	}
}

func TestSyncUsers(t *testing.T) {
	f := m365test.New(t)
	c := f.Client()
	ctx := context.Background()
	skus, err := c.SKUs(ctx)
	if err != nil || len(skus) != 1 || skus[0].Free() != 24 {
		t.Fatalf("SKUs = %+v, %v", skus, err)
	}
	users := []m365.User{
		{UID: "anna", GivenName: "Anna", Surname: "Ek"},
		{UID: "bo", GivenName: "Bo", Surname: "Lind", Disabled: true},
	}
	opt := m365.SyncOptions{Domain: "contoso.se", UsageLocation: "SE", SKU: "sku-bp", NewPassword: func() string { return "abcd-1234-efgh" }}
	res, err := c.SyncUsers(ctx, users, opt)
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Action != m365.Created || res[0].Password != "abcd-1234-efgh" || !res[0].Licensed || res[0].UPN != "anna@contoso.se" {
		t.Fatalf("anna: %+v", res[0])
	}
	if res[1].Action != m365.Created || res[1].Licensed || f.Users["bo@contoso.se"]["accountEnabled"] != false {
		t.Fatalf("bo: %+v %v", res[1], f.Users["bo@contoso.se"])
	}

	// Andra körningen ändrar bara det som skiljer sig.
	users[0].Surname = "Ekström"
	res, err = c.SyncUsers(ctx, users, opt)
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Action != m365.Updated || res[0].Password != "" || f.Users["anna@contoso.se"]["surname"] != "Ekström" {
		t.Fatalf("anna andra gången: %+v", res[0])
	}
	if res[1].Action != m365.Unchanged {
		t.Fatalf("bo andra gången: %+v", res[1])
	}

	// Utan landskod kan licensen inte delas ut; felet står per användare.
	res, err = c.SyncUsers(ctx, []m365.User{{UID: "cecilia", GivenName: "Cecilia"}}, m365.SyncOptions{Domain: "contoso.se", SKU: "sku-bp", NewPassword: opt.NewPassword})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Action != m365.Created || res[0].Error == "" || res[0].Password == "" {
		t.Fatalf("cecilia: %+v", res[0])
	}
}

func TestEnsureTeam(t *testing.T) {
	f := m365test.New(t)
	f.TeamRetries = 2
	c := f.Client()
	ctx := context.Background()
	var msgs []string
	res, err := c.EnsureTeam(ctx, m365.Team{Name: "Ekonomi & Lön", OwnerIDs: []string{"admin-id"}, MemberIDs: []string{"u1", "u2"}},
		func(m string) { msgs = append(msgs, m) })
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.Added != 2 || res.SiteURL != "https://contoso.sharepoint.com/sites/ekonomi-lon" || len(msgs) != 2 {
		t.Fatalf("EnsureTeam = %+v, meddelanden %q", res, msgs)
	}
	if !f.Teams[res.GroupID] || !slices.Equal(f.Members[res.GroupID], []string{"admin-id", "u1", "u2"}) {
		t.Fatalf("team %v medlemmar %v", f.Teams, f.Members[res.GroupID])
	}
	res2, err := c.EnsureTeam(ctx, m365.Team{Name: "Ekonomi & Lön", OwnerIDs: []string{"admin-id"}, MemberIDs: []string{"u1", "u3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Created || res2.Added != 1 || res2.GroupID != res.GroupID || len(f.Groups) != 1 {
		t.Fatalf("andra EnsureTeam = %+v", res2)
	}
	if _, err := c.EnsureTeam(ctx, m365.Team{Name: "Utan ägare"}, nil); err == nil {
		t.Fatal("team utan ägare godtogs")
	}
}

func TestGraphErrorsAndRetry(t *testing.T) {
	f := m365test.New(t)
	c := f.Client()
	err := c.Do(context.Background(), "GET", "/users/finns-inte@contoso.se", nil, nil)
	var ge *m365.Error
	if !m365.IsNotFound(err) || !errors.As(err, &ge) || ge.Message != "Resource does not exist" {
		t.Fatalf("fel = %v", err)
	}
	if got := m365.MailNickname("Åsa Öberg's team!"); got != "asa-oberg-s-team" {
		t.Fatalf("m365.MailNickname = %q", got)
	}
	if m365.ValidUsageLocation("SE") != nil || m365.ValidUsageLocation("se") == nil || m365.ValidUsageLocation("SWE") == nil {
		t.Fatal("m365.ValidUsageLocation")
	}
}
