package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// PowerShellClientID is Microsoft Graph PowerShell's public client. It
// is only used for the first sign-in with a device code, to create
// the conductor's own app registration.
const PowerShellClientID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

// SetupScopes are the delegated permissions the first sign-in asks
// for. They are enough to create the app registration and give it permissions.
var SetupScopes = []string{
	"https://graph.microsoft.com/Application.ReadWrite.All",
	"https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All",
	"https://graph.microsoft.com/Directory.Read.All",
	"https://graph.microsoft.com/User.Read",
}

var tenantRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.onmicrosoft\.com$`)

// ValidTenantDomain checks that s looks like foretaget.onmicrosoft.com.
func ValidTenantDomain(s string) error {
	if !tenantRE.MatchString(strings.ToLower(strings.TrimSpace(s))) {
		return errors.New("enter the tenant name ending in .onmicrosoft.com, for example example.onmicrosoft.com")
	}
	return nil
}

// TenantID looks up the tenant's ID from its name (foretaget.onmicrosoft.com).
func TenantID(ctx context.Context, hc *http.Client, login, tenant string) (string, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	u := strings.TrimSuffix(login, "/") + "/" + url.PathEscape(tenant) + "/v2.0/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("cannot reach Microsoft's sign-in: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("the tenant %s does not exist at Microsoft", tenant)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the Microsoft sign-in answered %s", resp.Status)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", err
	}
	// Issuer is https://login.microsoftonline.com/{tenant-id}/v2.0.
	parts := strings.Split(strings.TrimSuffix(doc.Issuer, "/"), "/")
	if len(parts) < 2 || len(parts[len(parts)-2]) != 36 {
		return "", fmt.Errorf("unexpected answer from Microsoft's sign-in: %q", doc.Issuer)
	}
	return parts[len(parts)-2], nil
}

// tokenResponse is the answer from the token endpoint.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

func postForm(ctx context.Context, hc *http.Client, u string, form url.Values) (*tokenResponse, int, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot reach Microsoft's sign-in: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	var t tokenResponse
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("unexpected answer from Microsoft's sign-in (%s)", resp.Status)
	}
	return &t, resp.StatusCode, nil
}

// DeviceLogin is an ongoing sign-in with a device code.
type DeviceLogin struct {
	// UserCode is entered at VerificationURI by the person signing in.
	UserCode        string
	VerificationURI string
	Expires         time.Time

	hc         *http.Client
	tokenURL   string
	clientID   string
	deviceCode string
	interval   time.Duration
}

// StartDeviceLogin starts a sign-in with a device code against the tenant.
func StartDeviceLogin(ctx context.Context, hc *http.Client, login, tenant, clientID string, scopes []string) (*DeviceLogin, error) {
	base := strings.TrimSuffix(login, "/") + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/"
	if hc == nil {
		hc = http.DefaultClient
	}
	form := url.Values{"client_id": {clientID}, "scope": {strings.Join(scopes, " ")}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"devicecode", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach Microsoft's sign-in: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
		Description     string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("unexpected answer from Microsoft's sign-in (%s)", resp.Status)
	}
	if resp.StatusCode != http.StatusOK || r.DeviceCode == "" {
		return nil, fmt.Errorf("could not start the sign-in at Microsoft: %s %s", r.Error, firstLine(r.Description))
	}
	if r.Interval <= 0 {
		r.Interval = 5
	}
	return &DeviceLogin{
		UserCode: r.UserCode, VerificationURI: r.VerificationURI,
		Expires: time.Now().Add(time.Duration(r.ExpiresIn) * time.Second),
		hc:      hc, tokenURL: base + "token", clientID: clientID, deviceCode: r.DeviceCode,
		interval: time.Duration(r.Interval) * time.Second,
	}, nil
}

// ErrLoginExpired means that nobody signed in before the code expired.
var ErrLoginExpired = errors.New("the sign-in code expired before anyone signed in")

// Wait waits until the sign-in is done and gives an access token.
func (d *DeviceLogin) Wait(ctx context.Context, sleep func(context.Context, time.Duration) error) (string, error) {
	if sleep == nil {
		sleep = (&Client{}).sleep
	}
	for {
		t, _, err := postForm(ctx, d.hc, d.tokenURL, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"client_id":   {d.clientID},
			"device_code": {d.deviceCode},
		})
		if err != nil {
			return "", err
		}
		switch t.Error {
		case "":
			if t.AccessToken == "" {
				return "", errors.New("the sign-in at Microsoft gave no token")
			}
			return t.AccessToken, nil
		case "authorization_pending":
		case "slow_down":
			d.interval += 5 * time.Second
		case "expired_token", "code_expired":
			return "", ErrLoginExpired
		case "authorization_declined", "access_denied":
			return "", errors.New("the sign-in was cancelled")
		default:
			return "", fmt.Errorf("the sign-in failed: %s %s", t.Error, firstLine(t.Description))
		}
		if err := sleep(ctx, d.interval); err != nil {
			return "", err
		}
	}
}

// StaticToken always gives the same token.
func StaticToken(tok string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return tok, nil }
}

// AppCredentials is the conductor's own app registration in the tenant.
type AppCredentials struct {
	TenantID string
	ClientID string
	Secret   string
}

// TokenSource gives the app's token (client credentials) and renews it in time.
func (a AppCredentials) TokenSource(hc *http.Client, login string) func(context.Context) (string, error) {
	var (
		mu     sync.Mutex
		tok    string
		expiry time.Time
	)
	u := strings.TrimSuffix(login, "/") + "/" + url.PathEscape(a.TenantID) + "/oauth2/v2.0/token"
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if tok != "" && time.Now().Before(expiry) {
			return tok, nil
		}
		t, status, err := postForm(ctx, hc, u, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {a.ClientID},
			"client_secret": {a.Secret},
			"scope":         {"https://graph.microsoft.com/.default"},
		})
		if err != nil {
			return "", err
		}
		if status != http.StatusOK || t.AccessToken == "" {
			return "", fmt.Errorf("the app could not sign in to the tenant: %s %s", t.Error, firstLine(t.Description))
		}
		tok = t.AccessToken
		expiry = time.Now().Add(time.Duration(max(t.ExpiresIn-300, 60)) * time.Second)
		return tok, nil
	}
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}
