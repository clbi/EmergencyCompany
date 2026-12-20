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

// Team är ett team (en Microsoft 365-grupp med Teams och SharePoint).
type Team struct {
	Name         string
	MailNickname string
	Description  string
	// OwnerIDs och MemberIDs är användarnas objekt-ID i tenanten.
	OwnerIDs  []string
	MemberIDs []string
}

// TeamResult är vad EnsureTeam gjorde.
type TeamResult struct {
	Name    string `json:"name"`
	GroupID string `json:"groupId"`
	Mail    string `json:"mail,omitempty"`
	SiteURL string `json:"siteUrl,omitempty"`
	Created bool   `json:"created"`
	Added   int    `json:"added"`
}

var nickRE = regexp.MustCompile(`[^a-z0-9-]+`)

// MailNickname gör ett e-postnamn av ett gruppnamn, till exempel
// "Ekonomi & Lön" -> "ekonomi-lon".
func MailNickname(name string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.ToLower(name)) {
		if r < 0x300 || r > 0x36f { // ta bort accenter och prickar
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

// EnsureTeam skapar gruppen och teamet om de inte finns och lägger till
// medlemmar som saknas. Medlemmar tas aldrig bort. progress får meddelanden
// när det tar tid.
func (c *Client) EnsureTeam(ctx context.Context, t Team, progress func(string)) (*TeamResult, error) {
	if progress == nil {
		progress = func(string) {}
	}
	if len(t.OwnerIDs) == 0 {
		return nil, fmt.Errorf("teamet %s behöver en ägare", t.Name)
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
			return nil, fmt.Errorf("skapa gruppen %s: %w", t.Name, err)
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
		if err != nil && !statusIs(err, http.StatusBadRequest) { // 400: finns redan
			return nil, fmt.Errorf("lägg till medlem i %s: %w", t.Name, err)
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

// createTeam gör gruppen till ett team. En ny grupp syns inte för Teams på
// en stund, så 404 försöks igen i upp till 20 minuter.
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
			return fmt.Errorf("skapa teamet %s: %w", name, err)
		}
		progress(fmt.Sprintf("väntar på att Microsoft ska bli klar med gruppen %s (försök %d)", name, attempt))
		wait := 10 * time.Second
		if attempt > 3 {
			wait = time.Minute
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}
