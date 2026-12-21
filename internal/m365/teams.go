package m365

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// Team is a team (a Microsoft 365 group with Teams and SharePoint).
type Team struct {
	Name         string
	MailNickname string
	Description  string
	// OwnerIDs and MemberIDs are the users' object IDs in the tenant.
	OwnerIDs  []string
	MemberIDs []string
}

// TeamResult is what EnsureTeam did.
type TeamResult struct {
	Name    string `json:"name"`
	GroupID string `json:"groupId"`
	Mail    string `json:"mail,omitempty"`
	SiteURL string `json:"siteUrl,omitempty"`
	Created bool   `json:"created"`
	Added   int    `json:"added"`
}

var nickRE = regexp.MustCompile(`[^a-z0-9-]+`)

// MailNickname makes an email name from a group name, for example
// "Ekonomi & Lön" -> "ekonomi-lon".
func MailNickname(name string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.ToLower(name)) {
		if r < 0x300 || r > 0x36f { // remove accents and dots
			b.WriteRune(r)
		}
	}
	s := strings.Trim(nickRE.ReplaceAllString(b.String(), "-"), "-")
	if s == "" {
		s = "team"
	}
	return s[:min(len(s), 60)]
}

type graphGroup struct {
	ID      string   `json:"id"`
	Mail    string   `json:"mail"`
	Options []string `json:"resourceProvisioningOptions"`
}

// EnsureTeam creates the group and the team if they do not exist and adds
// members that are missing. Members are never removed. progress gets messages
// when it takes time.
func (c *Client) EnsureTeam(ctx context.Context, t Team, progress func(string)) (*TeamResult, error) {
	if progress == nil {
		progress = func(string) {}
	}
	if len(t.OwnerIDs) == 0 {
		return nil, fmt.Errorf("the team %s needs an owner", t.Name)
	}
	if t.MailNickname == "" {
		t.MailNickname = MailNickname(t.Name)
	}
	res := &TeamResult{Name: t.Name}
	gs, err := list[graphGroup](ctx, c, "/groups?"+filter("mailNickname eq "+odataString(t.MailNickname))+"&$select=id,mail,resourceProvisioningOptions")
	if err != nil {
		return nil, err
	}
	var g graphGroup
	if len(gs) > 0 {
		g = gs[0]
	} else {
		owners := make([]string, 0, len(t.OwnerIDs))
		for _, id := range t.OwnerIDs {
			owners = append(owners, c.ref(id))
		}
		if err := c.Do(ctx, http.MethodPost, "/groups", map[string]any{
			"displayName":        t.Name,
			"description":        t.Description,
			"mailNickname":       t.MailNickname,
			"mailEnabled":        true,
			"securityEnabled":    false,
			"groupTypes":         []string{"Unified"},
			"visibility":         "Private",
			"owners@odata.bind":  owners,
			"members@odata.bind": owners,
		}, &g); err != nil {
			return nil, fmt.Errorf("create the group %s: %w", t.Name, err)
		}
		res.Created = true
	}
	res.GroupID, res.Mail = g.ID, g.Mail

	type member struct {
		ID string `json:"id"`
	}
	have, err := list[member](ctx, c, "/groups/"+g.ID+"/members?$select=id")
	if err != nil {
		return nil, err
	}
	for _, id := range append(slices.Clone(t.OwnerIDs), t.MemberIDs...) {
		if slices.Contains(have, member{id}) {
			continue
		}
		err := c.Do(ctx, http.MethodPost, "/groups/"+g.ID+"/members/$ref", map[string]string{"@odata.id": c.ref(id)}, nil)
		if err != nil && !statusIs(err, http.StatusBadRequest) { // 400: already exists
			return nil, fmt.Errorf("add member to %s: %w", t.Name, err)
		}
		have = append(have, member{id})
		res.Added++
	}

	if !slices.Contains(g.Options, "Team") {
		if err := c.createTeam(ctx, g.ID, t.Name, progress); err != nil {
			return nil, err
		}
	}
	var site struct {
		WebURL string `json:"webUrl"`
	}
	if err := c.Do(ctx, http.MethodGet, "/groups/"+g.ID+"/sites/root?$select=webUrl", nil, &site); err == nil {
		res.SiteURL = site.WebURL
	}
	return res, nil
}

// createTeam makes the group a team. A new group is not visible to Teams for
// a while, so 404 is retried for up to 20 minutes.
func (c *Client) createTeam(ctx context.Context, groupID, name string, progress func(string)) error {
	deadline := time.Now().Add(20 * time.Minute)
	for attempt := 1; ; attempt++ {
		err := c.Do(ctx, http.MethodPut, "/groups/"+groupID+"/team", map[string]any{
			"memberSettings":    map[string]bool{"allowCreateUpdateChannels": true},
			"messagingSettings": map[string]bool{"allowUserEditMessages": true, "allowUserDeleteMessages": true},
		}, nil)
		if err == nil || statusIs(err, http.StatusConflict) {
			return nil
		}
		if !IsNotFound(err) || time.Now().After(deadline) {
			return fmt.Errorf("create the team %s: %w", name, err)
		}
		progress(fmt.Sprintf("waiting for Microsoft to finish the group %s (attempt %d)", name, attempt))
		wait := 10 * time.Second
		if attempt > 3 {
			wait = time.Minute
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}
