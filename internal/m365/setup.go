package m365

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// AppPermissions är de programbehörigheter i Microsoft Graph som dirigentens
// app får. De räcker för domän, användare, licenser, grupper och Teams.
var AppPermissions = []string{
	"Organization.Read.All",
	"Domain.ReadWrite.All",
	"User.ReadWrite.All",
	"LicenseAssignment.ReadWrite.All",
	"Group.ReadWrite.All",
	"Sites.Read.All",
}

// filter bygger en $filter-parameter.
func filter(expr string) string {
	return "$filter=" + strings.ReplaceAll(url.QueryEscape(expr), "+", "%20")
}

// Setup är resultatet av att skapa appregistreringen.
type Setup struct {
	App AppCredentials
	// AdminID är den inloggade administratörens objekt-ID. Den blir ägare
	// till grupperna, eftersom Teams kräver en ägare.
	AdminID string
	// AdminUPN är administratörens inloggningsnamn.
	AdminUPN string
}

// CreateApp skapar (eller återanvänder) en appregistrering med namnet name,
// ger den AppPermissions med administratörens medgivande och skapar en ny
// klienthemlighet. c ska använda administratörens delegerade token.
func CreateApp(ctx context.Context, c *Client, name string) (*Setup, error) {
	var org struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if err := c.Do(ctx, http.MethodGet, "/organization?$select=id", nil, &org); err != nil {
		return nil, fmt.Errorf("läs tenanten: %w", err)
	}
	if len(org.Value) == 0 {
		return nil, errors.New("hittar ingen organisation i tenanten")
	}
	var me struct {
		ID  string `json:"id"`
		UPN string `json:"userPrincipalName"`
	}
	if err := c.Do(ctx, http.MethodGet, "/me?$select=id,userPrincipalName", nil, &me); err != nil {
		return nil, fmt.Errorf("läs den inloggade administratören: %w", err)
	}

	type appRole struct {
		ID    string `json:"id"`
		Value string `json:"value"`
	}
	type sp struct {
		ID       string    `json:"id"`
		AppID    string    `json:"appId"`
		AppRoles []appRole `json:"appRoles"`
	}
	graphSPs, err := list[sp](ctx, c, "/servicePrincipals?"+filter("appId eq "+odataString(GraphAppID))+"&$select=id,appId,appRoles")
	if err != nil {
		return nil, fmt.Errorf("hitta Microsoft Graph i tenanten: %w", err)
	}
	if len(graphSPs) == 0 {
		return nil, errors.New("hittar inte Microsoft Graph i tenanten")
	}
	graph := graphSPs[0]
	roleIDs := map[string]string{}
	for _, r := range graph.AppRoles {
		roleIDs[r.Value] = r.ID
	}
	var access []map[string]string
	for _, p := range AppPermissions {
		id, ok := roleIDs[p]
		if !ok {
			return nil, fmt.Errorf("behörigheten %s finns inte i Microsoft Graph", p)
		}
		access = append(access, map[string]string{"id": id, "type": "Role"})
	}
	required := []map[string]any{{"resourceAppId": GraphAppID, "resourceAccess": access}}

	type application struct {
		ID    string `json:"id"`
		AppID string `json:"appId"`
	}
	apps, err := list[application](ctx, c, "/applications?"+filter("displayName eq "+odataString(name))+"&$select=id,appId")
	if err != nil {
		return nil, fmt.Errorf("leta efter appregistreringen: %w", err)
	}
	var app application
	if len(apps) > 0 {
		app = apps[0]
		if err := c.Do(ctx, http.MethodPatch, "/applications/"+app.ID, map[string]any{"requiredResourceAccess": required}, nil); err != nil {
			return nil, fmt.Errorf("uppdatera appregistreringen: %w", err)
		}
	} else if err := c.Do(ctx, http.MethodPost, "/applications", map[string]any{
		"displayName":            name,
		"signInAudience":         "AzureADMyOrg",
		"requiredResourceAccess": required,
		"notes":                  "Skapad av EmergencyCompany-dirigenten för att konfigurera tenanten.",
	}, &app); err != nil {
		return nil, fmt.Errorf("skapa appregistreringen: %w", err)
	}

	sps, err := list[sp](ctx, c, "/servicePrincipals?"+filter("appId eq "+odataString(app.AppID))+"&$select=id,appId")
	if err != nil {
		return nil, err
	}
	var own sp
	if len(sps) > 0 {
		own = sps[0]
	} else if err := c.Do(ctx, http.MethodPost, "/servicePrincipals", map[string]string{"appId": app.AppID}, &own); err != nil {
		return nil, fmt.Errorf("skapa tjänstekontot för appen: %w", err)
	}

	type assignment struct {
		AppRoleID  string `json:"appRoleId"`
		ResourceID string `json:"resourceId"`
	}
	have, err := list[assignment](ctx, c, "/servicePrincipals/"+own.ID+"/appRoleAssignments")
	if err != nil {
		return nil, err
	}
	for _, p := range AppPermissions {
		id := roleIDs[p]
		if slices.ContainsFunc(have, func(a assignment) bool { return a.AppRoleID == id && a.ResourceID == graph.ID }) {
			continue
		}
		if err := c.Do(ctx, http.MethodPost, "/servicePrincipals/"+graph.ID+"/appRoleAssignedTo", map[string]string{
			"principalId": own.ID, "resourceId": graph.ID, "appRoleId": id,
		}, nil); err != nil {
			return nil, fmt.Errorf("ge appen behörigheten %s: %w", p, err)
		}
	}

	var pw struct {
		SecretText string `json:"secretText"`
	}
	if err := c.Do(ctx, http.MethodPost, "/applications/"+app.ID+"/addPassword", map[string]any{
		"passwordCredential": map[string]string{
			"displayName": "dirigent " + time.Now().UTC().Format("2006-01-02"),
			"endDateTime": time.Now().UTC().AddDate(2, 0, 0).Format(time.RFC3339),
		},
	}, &pw); err != nil {
		return nil, fmt.Errorf("skapa klienthemlighet: %w", err)
	}
	return &Setup{
		App:     AppCredentials{TenantID: org.Value[0].ID, ClientID: app.AppID, Secret: pw.SecretText},
		AdminID: me.ID, AdminUPN: me.UPN,
	}, nil
}

// WaitReady väntar tills appen kan logga in och läsa tenanten. Nya
// hemligheter och behörigheter tar en stund att slå igenom hos Microsoft.
func WaitReady(ctx context.Context, c *Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := c.Do(ctx, http.MethodGet, "/domains?$select=id", nil, nil)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("appen kommer inte åt tenanten: %w", err)
		}
		if err := c.sleep(ctx, 10*time.Second); err != nil {
			return err
		}
	}
}
