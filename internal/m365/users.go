package m365

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// SKU är en licenstyp som tenanten har köpt.
type SKU struct {
	ID         string `json:"skuId"`
	PartNumber string `json:"skuPartNumber"`
	Enabled    int    `json:"enabled"`
	Consumed   int    `json:"consumedUnits"`
}

// Free är antalet lediga licenser.
func (s SKU) Free() int { return s.Enabled - s.Consumed }

// SKUs ger tenantens licenser.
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

// User är en användare från katalogen.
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
	// UsageLocation är landskoden som licenser kräver, till exempel SE.
	UsageLocation string
	// SKU är licensens ID, eller tom för att inte dela ut licenser.
	SKU string
	// NewPassword ger startlösenord för nya användare.
	NewPassword func() string
	// Federated betyder att domänen är federerad till identitetstjänsten:
	// användarna loggar in med passkey och startlösenordet lämnas inte ut.
	Federated bool
}

// UserResult är vad SyncUsers gjorde med en användare.
type UserResult struct {
	UID    string `json:"uid"`
	UPN    string `json:"upn"`
	ID     string `json:"id,omitempty"`
	Action string `json:"action"`
	// Password är startlösenordet, bara när användaren skapades nu.
	Password string `json:"-"`
	Licensed bool   `json:"licensed"`
	Error    string `json:"error,omitempty"`
}

// Åtgärder i UserResult.
const (
	Created   = "created"
	Updated   = "updated"
	Unchanged = "unchanged"
	Failed    = "failed"
	// Blocked är en användare som tagits bort ur katalogen: kontot är
	// spärrat och utloggat men finns kvar, med sin e-post och sina filer.
	Blocked = "blocked, removed from the directory"
	// Deleted är en användare som tagits bort i tenanten. Microsoft kan
	// återställa den i 30 dagar.
	Deleted = "deleted"
)

// LegacyActions översätter åtgärder som en äldre dirigent sparade på svenska.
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

// SyncUsers skapar och uppdaterar användarna i tenanten så att de stämmer
// med katalogen. Användare som bara finns i tenanten lämnas orörda. Ett fel
// för en användare stoppar inte de andra; det står i resultatet.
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
	// onPremisesImmutableId är användarnamnet: det är vad identitetstjänsten
	// skickar som NameID när domänen är federerad.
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
		return fail("läs", err)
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
		// Ett konto som nyss stängts av loggas också ut överallt.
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
				// Kontot finns; lösenordet måste fortfarande lämnas ut.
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

// Block spärrar ett konto som tagits bort ur katalogen och loggar ut det
// från alla enheter. Kontot, licensen, e-posten och filerna finns kvar.
func (c *Client) Block(ctx context.Context, id string) error {
	if err := c.Do(ctx, http.MethodPatch, "/users/"+url.PathEscape(id), map[string]any{"accountEnabled": false}, nil); err != nil {
		if IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("block the account: %w", err)
	}
	if err := c.revokeSessions(ctx, id); err != nil {
		return fmt.Errorf("logga ut kontot: %w", err)
	}
	return nil
}

// DeleteUser tar bort ett konto i tenanten. Microsoft behåller det bland
// borttagna användare i 30 dagar, då det kan återställas.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	err := c.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(id), nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// ValidUsageLocation kontrollerar en landskod som SE.
func ValidUsageLocation(s string) error {
	if len(s) != 2 || strings.ToUpper(s) != s || strings.ContainsFunc(s, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		return fmt.Errorf("enter a country code with two capital letters, for example SE")
	}
	return nil
}
