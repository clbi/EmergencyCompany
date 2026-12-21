package m365_test

import (
	"context"
	"slices"
	"testing"

	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/m365/m365test"
)

func TestFederateAndUsers(t *testing.T) {
	f := m365test.New(t)
	f.Domains["contoso.se"] = &m365.Domain{ID: "contoso.se", IsVerified: true}
	c := f.Client()
	ctx := context.Background()
	opt := m365.SyncOptions{Domain: "contoso.se", NewPassword: func() string { return "abcd-1234-efgh" }}

	// A user who existed before the federation gets their ImmutableID.
	f.Users["anna@contoso.se"] = map[string]any{"id": "anna-id", "userPrincipalName": "anna@contoso.se", "accountEnabled": true, "givenName": "Anna", "displayName": "Anna", "assignedLicenses": []any{}}
	res, err := c.SyncUsers(ctx, []m365.User{{UID: "anna", GivenName: "Anna"}}, opt)
	if err != nil || res[0].Action != m365.Updated || f.Users["anna@contoso.se"]["onPremisesImmutableId"] != "anna" {
		t.Fatalf("anna: %+v %v %v", res, err, f.Users["anna@contoso.se"])
	}

	fed := m365.Federation{DisplayName: "Contoso", IssuerURI: "https://id.contoso.se/saml/metadata", SignInURI: "https://id.contoso.se/saml/sso",
		SignOutURI: "https://id.contoso.se/logout", SigningCert: []byte{1, 2, 3}}
	if err := c.Federate(ctx, "contoso.onmicrosoft.com", fed); err == nil {
		t.Fatal("the onmicrosoft.com domain was federated")
	}
	if err := c.Federate(ctx, "contoso.se", m365.Federation{IssuerURI: "x"}); err == nil {
		t.Fatal("incomplete federation was accepted")
	}
	if on, _ := c.Federated(ctx, "contoso.se"); on {
		t.Fatal("federated too early")
	}
	if err := c.Federate(ctx, "contoso.se", fed); err != nil {
		t.Fatal(err)
	}
	got := f.Federation["contoso.se"]
	if got["preferredAuthenticationProtocol"] != "saml" || got["passiveSignInUri"] != fed.SignInURI || got["signingCertificate"] != "AQID" ||
		got["federatedIdpMfaBehavior"] != "acceptIfMfaDoneByFederatedIdp" || got["@odata.type"] != "#microsoft.graph.internalDomainFederation" {
		t.Fatalf("federation: %v", got)
	}
	// Again (for example with a new certificate) updates the existing one.
	fed.SigningCert = []byte{4, 5, 6}
	if err := c.Federate(ctx, "contoso.se", fed); err != nil || f.Federation["contoso.se"]["signingCertificate"] != "BAUG" {
		t.Fatalf("uppdatera: %v %v", err, f.Federation["contoso.se"])
	}

	// New users in a federated domain get no initial password.
	opt.Federated = true
	res, err = c.SyncUsers(ctx, []m365.User{{UID: "anna", GivenName: "Anna"}, {UID: "bo", GivenName: "Bo"}}, opt)
	if err != nil || res[1].Action != m365.Created || res[1].Password != "" || f.Users["bo@contoso.se"]["onPremisesImmutableId"] != "bo" {
		t.Fatalf("bo: %+v %v", res, err)
	}

	// An account that is disabled in the directory is signed out.
	res, err = c.SyncUsers(ctx, []m365.User{{UID: "anna", GivenName: "Anna", Disabled: true}}, opt)
	if err != nil || res[0].Action != m365.Updated || !slices.Equal(f.Revoked, []string{"anna-id"}) {
		t.Fatalf("disabled: %+v %v %v", res, err, f.Revoked)
	}

	// Removed from the directory: blocked and signed out, and can be removed.
	bo := f.Users["bo@contoso.se"]["id"].(string)
	if err := c.Block(ctx, bo); err != nil || f.Users["bo@contoso.se"]["accountEnabled"] != false || f.Revoked[1] != bo {
		t.Fatalf("block: %v %v", err, f.Users["bo@contoso.se"])
	}
	if err := c.DeleteUser(ctx, bo); err != nil || f.Users["bo@contoso.se"] != nil {
		t.Fatalf("ta bort: %v", err)
	}
	if err := c.DeleteUser(ctx, bo); err != nil {
		t.Fatalf("ta bort igen: %v", err)
	}

	if err := c.Unfederate(ctx, "contoso.se"); err != nil || f.Federation["contoso.se"] != nil {
		t.Fatalf("ta bort federation: %v", err)
	}
}
