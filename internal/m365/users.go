package m365

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// SKU is a licence type the tenant has bought.
type SKU struct {
	ID         string `json:"skuId"`
	PartNumber string `json:"skuPartNumber"`
	Enabled    int    `json:"enabled"`
	Consumed   int    `json:"consumedUnits"`
}

// Free is the number of free licences.
func (s SKU) Free() int { return s.Enabled - s.Consumed }

// SKUs gives the tenant's licences.
func (c *Client) SKUs(ctx context.Context) ([]SKU, error) {
	type raw struct {
		ID         string `json:"skuId"`
		PartNumber string `json:"skuPartNumber"`
		Consumed   int    `json:"consumedUnits"`
		Status     string `json:"capabilityStatus"`
		Prepaid    struct {
			Enabled int `json:"enabled"`
		} `json:"prepaidUnits"`
	}
	rs, err := list[raw](ctx, c, "/subscribedSkus")
	if err != nil {
		return nil, err
	}
	var out []SKU
	for _, r := range rs {
		if r.Status != "" && r.Status != "Enabled" {
			continue
		}
		out = append(out, SKU{ID: r.ID, PartNumber: r.PartNumber, Enabled: r.Prepaid.Enabled, Consumed: r.Consumed})
	}
	return out, nil
}

// User is a user from the directory.
type User struct {
	UID         string
	GivenName   string
	Surname     string
	DisplayName string
	Disabled    bool
}

// SyncOptions styr SyncUsers.
type SyncOptions struct {
	Domain string
	// UsageLocation is the country code that licences require, for example SE.
	UsageLocation string
	// SKU is the licence's ID, or empty to not assign licences.
	SKU string
	// NewPassword gives initial passwords for new users.
	NewPassword func() string
	// Federated means that the domain is federated to the identity service:
	// the users sign in with a passkey and the initial password is not handed out.
	Federated bool
}

// UserResult is what SyncUsers did with a user.
type UserResult struct {
	UID    string `json:"uid"`
	UPN    string `json:"upn"`
	ID     string `json:"id,omitempty"`
	Action string `json:"action"`
	// Password is the initial password, only when the user was created now.
	Password string `json:"-"`
	Licensed bool   `json:"licensed"`
	Error    string `json:"error,omitempty"`
}

// Actions in UserResult.
const (
	Created   = "created"
	Updated   = "updated"
	Unchanged = "unchanged"
	Failed    = "failed"
	// Blocked is a user that has been removed from the directory: the account is
	// blocked and signed out but remains, with its email and its files.
	Blocked = "blocked, removed from the directory"
	// Deleted is a user that has been removed in the tenant. Microsoft can
	// restore it for 30 days.
	Deleted = "deleted"
)

// LegacyActions translates actions that an older conductor saved in Swedish.
var LegacyActions = map[string]string{
	"skapad":                          Created,
	"uppdaterad":                      Updated,
	"oförändrad":                      Unchanged,
	"misslyckades":                    Failed,
	"spärrad, borttagen ur katalogen": Blocked,
	"borttagen":                       Deleted,
}

type graphUser struct {
	ID               string            `json:"id"`
	AccountEnabled   bool              `json:"accountEnabled"`
	DisplayName      string            `json:"displayName"`
	GivenName        string            `json:"givenName"`
	Surname          string            `json:"surname"`
	UsageLocation    string            `json:"usageLocation"`
	ImmutableID      string            `json:"onPremisesImmutableId"`
	AssignedLicenses []assignedLicense `json:"assignedLicenses"`
}

type assignedLicense struct {
	SKU string `json:"skuId"`
}

// SyncUsers creates and updates the users in the tenant so that they match
// the directory. Users that only exist in the tenant are left alone. An error
// for one user does not stop the others; it is in the result.
func (c *Client) SyncUsers(ctx context.Context, users []User, opt SyncOptions) ([]UserResult, error) {
	var out []UserResult
	for _, u := range users {
		r := c.syncUser(ctx, u, opt)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		out = append(out, r)
	}
	return out, nil
}

func (u User) displayName() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	if n := strings.TrimSpace(u.GivenName + " " + u.Surname); n != "" {
		return n
	}
	return u.UID
}

func (c *Client) syncUser(ctx context.Context, u User, opt SyncOptions) UserResult {
	upn := u.UID + "@" + opt.Domain
	r := UserResult{UID: u.UID, UPN: upn, Action: Unchanged}
	fail := func(what string, err error) UserResult {
		r.Action, r.Error = Failed, what+": "+err.Error()
		return r
	}
	// onPremisesImmutableId is the user name: it is what the identity service
	// sends as NameID when the domain is federated.
	want := map[string]any{
		"accountEnabled":        !u.Disabled,
		"displayName":           u.displayName(),
		"givenName":             u.GivenName,
		"surname":               u.Surname,
		"onPremisesImmutableId": u.UID,
	}
	if opt.UsageLocation != "" {
		want["usageLocation"] = opt.UsageLocation
	}
	var g graphUser
	err := c.Do(ctx, http.MethodGet, "/users/"+url.PathEscape(upn)+"?$select=id,accountEnabled,displayName,givenName,surname,usageLocation,onPremisesImmutableId,assignedLicenses", nil, &g)
	switch {
	case IsNotFound(err):
		body := map[string]any{
			"userPrincipalName": upn,
			"mailNickname":      u.UID,
			"passwordProfile": map[string]any{
				"password":                      opt.NewPassword(),
				"forceChangePasswordNextSignIn": true,
			},
		}
		for k, v := range want {
			body[k] = v
		}
		if err := c.Do(ctx, http.MethodPost, "/users", body, &g); err != nil {
			return fail("skapa", err)
		}
		r.Action = Created
		if !opt.Federated {
			r.Password = body["passwordProfile"].(map[string]any)["password"].(string)
		}
	case err != nil:
		return fail("read", err)
	default:
		patch := map[string]any{}
		if g.AccountEnabled != !u.Disabled {
			patch["accountEnabled"] = !u.Disabled
		}
		if g.DisplayName != want["displayName"] {
			patch["displayName"] = want["displayName"]
		}
		if g.GivenName != u.GivenName {
			patch["givenName"] = u.GivenName
		}
		if g.Surname != u.Surname {
			patch["surname"] = u.Surname
		}
		if opt.UsageLocation != "" && g.UsageLocation != opt.UsageLocation {
			patch["usageLocation"] = opt.UsageLocation
		}
		if g.ImmutableID != u.UID {
			patch["onPremisesImmutableId"] = u.UID
		}
		if len(patch) > 0 {
			if err := c.Do(ctx, http.MethodPatch, "/users/"+g.ID, patch, nil); err != nil {
				return fail("uppdatera", err)
			}
			r.Action = Updated
		}
		// An account that was just disabled is also signed out everywhere.
		if g.AccountEnabled && u.Disabled {
			if err := c.revokeSessions(ctx, g.ID); err != nil {
				return fail("logga ut", err)
			}
		}
	}
	r.ID = g.ID
	has := slices.Contains(g.AssignedLicenses, assignedLicense{SKU: opt.SKU})
	r.Licensed = opt.SKU != "" && has
	if opt.SKU != "" && !has && !u.Disabled {
		if err := c.Do(ctx, http.MethodPost, "/users/"+g.ID+"/assignLicense", map[string]any{
			"addLicenses":    []map[string]any{{"skuId": opt.SKU, "disabledPlans": []string{}}},
			"removeLicenses": []string{},
		}, nil); err != nil {
			created := r.Action == Created
			res := fail("licens", err)
			if created {
				// The account exists; the password must still be handed out.
				res.Action = Created
			}
			return res
		}
		r.Licensed = true
	}
	return r
}

func (c *Client) revokeSessions(ctx context.Context, id string) error {
	return c.Do(ctx, http.MethodPost, "/users/"+url.PathEscape(id)+"/revokeSignInSessions", nil, nil)
}

// Block blocks an account that has been removed from the directory and signs it out
// from all devices. The account, the licence, the email and the files remain.
func (c *Client) Block(ctx context.Context, id string) error {
	if err := c.Do(ctx, http.MethodPatch, "/users/"+url.PathEscape(id), map[string]any{"accountEnabled": false}, nil); err != nil {
		if IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("block the account: %w", err)
	}
	if err := c.revokeSessions(ctx, id); err != nil {
		return fmt.Errorf("sign out the account: %w", err)
	}
	return nil
}

// DeleteUser removes an account in the tenant. Microsoft keeps it among
// deleted users for 30 days, when it can be restored.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	err := c.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(id), nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ValidUsageLocation checks a country code like SE.
func ValidUsageLocation(s string) error {
	if len(s) != 2 || strings.ToUpper(s) != s || strings.ContainsFunc(s, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		return fmt.Errorf("enter a country code with two capital letters, for example SE")
	}
	return nil
}
