package entra

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/m365"
)

func TestExport(t *testing.T) {
	pages := map[string]any{
		"/organization": []any{map[string]any{"displayName": "Exempel AB"}},
		"/domains": []any{
			map[string]any{"id": "exempel.onmicrosoft.com", "isVerified": true, "isInitial": true},
			map[string]any{"id": "exempel.se", "isVerified": true, "isDefault": true, "supportedServices": []string{"Email"}},
		},
		"/subscribedSkus": []any{map[string]any{"skuPartNumber": "SPB", "consumedUnits": 3, "capabilityStatus": "Enabled", "prepaidUnits": map[string]any{"enabled": 5}}},
		"/users": []any{
			map[string]any{"id": "u1", "userPrincipalName": "anna@exempel.se", "givenName": "Anna", "surname": "Svensson", "mail": "Anna@exempel.se",
				"proxyAddresses": []string{"SMTP:anna@exempel.se", "smtp:a@exempel.se", "smtp:anna@exempel.onmicrosoft.com"}, "accountEnabled": true,
				"businessPhones": []string{"08-1"}, "manager": map[string]any{"id": "u2"}},
			map[string]any{"id": "u2", "userPrincipalName": "b.aberg@exempel.se", "displayName": "Bertil Åberg", "accountEnabled": true, "onPremisesSamAccountName": "bertil"},
			map[string]any{"id": "u3", "userPrincipalName": "gast_x.se#EXT#@exempel.onmicrosoft.com", "displayName": "Gäst", "userType": "Guest", "accountEnabled": true},
		},
		"/groups": []any{
			map[string]any{"id": "g1", "displayName": "Ekonomi", "mailNickname": "Ekonomi", "groupTypes": []string{"Unified"}, "resourceProvisioningOptions": []string{"Team"}},
			map[string]any{"id": "g2", "displayName": "VPN-användare", "mailNickname": "00000000-x", "securityEnabled": true},
		},
		"/groups/g1/transitiveMembers/microsoft.graph.user": []any{map[string]any{"id": "u1"}, map[string]any{"id": "u3"}},
		"/groups/g2/transitiveMembers/microsoft.graph.user": []any{map[string]any{"id": "u2"}},
		"/devices": []any{
			map[string]any{"displayName": "PC17", "operatingSystem": "Windows", "trustType": "AzureAd"},
			map[string]any{"displayName": "iPhone", "operatingSystem": "iOS", "trustType": "Workplace"},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		v, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": v})
	}))
	defer srv.Close()
	c := &m365.Client{Graph: srv.URL, Token: m365.StaticToken("tok")}
	b, err := Export(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := b.Manifest.Suggestions
	if s.Company != "Exempel AB" || s.Domain != "exempel.se" || s.TenantDomain != "exempel.onmicrosoft.com" {
		t.Fatalf("förslag: %+v", s)
	}
	if len(b.Licenses) != 1 || b.Licenses[0].Enabled != 5 || len(b.Domains) != 2 {
		t.Fatalf("licenser/domäner: %+v %+v", b.Licenses, b.Domains)
	}
	byUID := map[string]int{}
	for i, u := range b.Users {
		byUID[u.UID] = i
	}
	anna := b.Users[byUID["anna"]]
	if anna.Mail != "anna@exempel.se" || anna.Phone != "08-1" || anna.Manager != "bertil" || strings.Join(anna.Aliases, ",") != "a@exempel.se" || strings.Join(anna.Groups, ",") != "ekonomi" {
		t.Fatalf("anna: %+v", anna)
	}
	bertil := b.Users[byUID["bertil"]]
	if bertil.GivenName != "Bertil" || bertil.Surname != "Åberg" || strings.Join(bertil.Groups, ",") != "vpn-anvandare" {
		t.Fatalf("bertil: %+v", bertil)
	}
	if len(b.Users) != 3 || !b.Users[byUID["gast_x.seext"]].System {
		t.Fatalf("användare: %+v", b.Users)
	}
	if b.Groups[0].Kind != "team" || b.Groups[1].Kind != "security" {
		t.Fatalf("grupper: %+v", b.Groups)
	}
	if len(b.Computers) != 1 || b.Computers[0].Join != "entra" {
		t.Fatalf("enheter: %+v", b.Computers)
	}
}
