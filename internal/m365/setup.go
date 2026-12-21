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

// AppPermissions are the application permissions in Microsoft Graph that the conductor's
// app gets. They are enough for domain, users, licences, groups and Teams.
var AppPermissions = []string{
	"Organization.Read.All",
	"Domain.ReadWrite.All",
	"User.ReadWrite.All",
	"LicenseAssignment.ReadWrite.All",
	"Group.ReadWrite.All",
	"Sites.Read.All",
}

// filter builds a $filter parameter.
func filter(expr string) string {
	return "$filter=" + strings.ReplaceAll(url.QueryEscape(expr), "+", "%20")
}

// Setup is the result of creating the app registration.
type Setup struct {
	App AppCredentials
	// AdminID is the signed-in administrator's object ID. They become the owner
	// of the groups, since Teams requires an owner.
	AdminID string
	// AdminUPN is the administrator's sign-in name.
	AdminUPN string
}

// CreateApp creates (or reuses) an app registration with the name name,
// gives it AppPermissions with the administrator's consent and creates a new
// client secret. c should use the administrator's delegated token.
func CreateApp(ctx context.Context, c *Client, name string) (*Setup, error) {
	var org struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if err := c.Do(ctx, http.MethodGet, "/organization?$select=id", nil, &org); err != nil {
		return nil, fmt.Errorf("read the tenant: %w", err)
	}
	if len(org.Value) == 0 {
		return nil, errors.New("found no organisation in the tenant")
	}
	var me struct {
		ID  string `json:"id"`
		UPN string `json:"userPrincipalName"`
	}
	if err := c.Do(ctx, http.MethodGet, "/me?$select=id,userPrincipalName", nil, &me); err != nil {
		return nil, fmt.Errorf("read the signed-in administrator: %w", err)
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
		return nil, fmt.Errorf("find Microsoft Graph in the tenant: %w", err)
	}
	if len(graphSPs) == 0 {
		return nil, errors.New("cannot find Microsoft Graph in the tenant")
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
			return nil, fmt.Errorf("the permission %s does not exist in Microsoft Graph", p)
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
		return nil, fmt.Errorf("look for the app registration: %w", err)
	}
	var app application
	if len(apps) > 0 {
		app = apps[0]
		if err := c.Do(ctx, http.MethodPatch, "/applications/"+app.ID, map[string]any{"requiredResourceAccess": required}, nil); err != nil {
			return nil, fmt.Errorf("update the app registration: %w", err)
		}
	} else if err := c.Do(ctx, http.MethodPost, "/applications", map[string]any{
		"displayName":            name,
		"signInAudience":         "AzureADMyOrg",
		"requiredResourceAccess": required,
		"notes":                  "Created by the EmergencyCompany conductor to configure the tenant.",
	}, &app); err != nil {
		return nil, fmt.Errorf("create the app registration: %w", err)
	}

	sps, err := list[sp](ctx, c, "/servicePrincipals?"+filter("appId eq "+odataString(app.AppID))+"&$select=id,appId")
	if err != nil {
		return nil, err
	}
	var own sp
	if len(sps) > 0 {
		own = sps[0]
	} else if err := c.Do(ctx, http.MethodPost, "/servicePrincipals", map[string]string{"appId": app.AppID}, &own); err != nil {
		return nil, fmt.Errorf("create the app's service principal: %w", err)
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
			return nil, fmt.Errorf("grant the app the permission %s: %w", p, err)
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
		return nil, fmt.Errorf("create client secret: %w", err)
	}
	return &Setup{
		App:     AppCredentials{TenantID: org.Value[0].ID, ClientID: app.AppID, Secret: pw.SecretText},
		AdminID: me.ID, AdminUPN: me.UPN,
	}, nil
}

// WaitReady waits until the app can sign in and read the tenant. New
// secrets and permissions take a while to take effect at Microsoft.
func WaitReady(ctx context.Context, c *Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := c.Do(ctx, http.MethodGet, "/domains?$select=id", nil, nil)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("the app cannot access the tenant: %w", err)
		}
		if err := c.sleep(ctx, 10*time.Second); err != nil {
			return err
		}
	}
}
