package idp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Mattermost Team Edition loggar in som mot GitLab: utan openid-scope,
// klienthemligheten i formuläret och användaren från /api/v4/user.
func TestGitLabCompatibleLogin(t *testing.T) {
	const cb = "https://chatt.exempel.se/signup/gitlab/complete"
	e := setup(t,
		Client{ID: "mattermost", Name: "Chatten", SecretSHA256: HashSecret("mm-hemlis"), RedirectURIs: []string{cb}, GitLab: true},
		Client{ID: "app", Name: "Appen", SecretSHA256: HashSecret("hemligt"), RedirectURIs: []string{appRedirect}},
	)
	q := url.Values{"response_type": {"code"}, "client_id": {"mattermost"}, "redirect_uri": {cb}, "state": {"mm-state"}}
	_, loc := e.login(q, "anna", "rätt-lösenord")
	if loc == nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != "mm-state" {
		t.Fatalf("ingen kod: %v", loc)
	}
	code, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {cb},
		"client_id": {"mattermost"}, "client_secret": {"mm-hemlis"}}, "", "")
	if code != 200 || !strings.EqualFold(tok["token_type"].(string), "bearer") {
		t.Fatalf("token: %d %v", code, tok)
	}
	user := func(token string) (int, map[string]any) {
		req, _ := http.NewRequest("GET", e.ts.URL+"/api/v4/user", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		return r.StatusCode, out
	}
	status, u := user(tok["access_token"].(string))
	if status != 200 || u["username"] != "anna" || u["email"] != "anna@exempel.se" || u["name"] != "Anna Svensson" {
		t.Fatalf("användare: %d %v", status, u)
	}
	id1, _ := u["id"].(float64)
	if id1 <= 0 || id1 > 1<<53 {
		t.Fatalf("id måste vara ett positivt heltal: %v", u["id"])
	}
	// Samma användare får samma id nästa gång.
	_, loc = e.login(q, "anna", "rätt-lösenord")
	_, tok2 := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {cb},
		"client_id": {"mattermost"}, "client_secret": {"mm-hemlis"}}, "", "")
	if _, u2 := user(tok2["access_token"].(string)); u2["id"] != u["id"] {
		t.Fatal("id ändrades mellan inloggningar")
	}
	// En vanlig OIDC-app kan inte använda GitLab-gränssnittet.
	_, loc = e.login(authQuery("app", ""), "anna", "rätt-lösenord")
	_, tok3 := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {appRedirect}}, "app", "hemligt")
	if status, _ := user(tok3["access_token"].(string)); status != http.StatusForbidden {
		t.Fatalf("OIDC-appens token godtogs: %d", status)
	}
	if status, _ := user("skräp"); status != http.StatusUnauthorized {
		t.Fatalf("ogiltig token: %d", status)
	}
}

func TestGitLabEmailFallback(t *testing.T) {
	for _, c := range []struct {
		claims map[string]any
		domain string
		want   string
	}{
		{map[string]any{"sub": "anna", "email": "anna@annat.se"}, "exempel.se", "anna@annat.se"},
		{map[string]any{"sub": "anna"}, "exempel.se", "anna@exempel.se"},
		{map[string]any{"sub": "anna", "email": ""}, "exempel.se", "anna@exempel.se"},
		{map[string]any{"sub": "anna"}, "", ""},
	} {
		if got := gitlabEmail(c.claims, c.domain); got != c.want {
			t.Errorf("%v %q: %q, vill ha %q", c.claims, c.domain, got, c.want)
		}
	}
}
