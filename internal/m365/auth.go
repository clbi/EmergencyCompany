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

// PowerShellClientID är Microsoft Graph PowerShells publika klient. Den
// används bara för den första inloggningen med enhetskod, för att skapa
// dirigentens egen appregistrering.
const PowerShellClientID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

// SetupScopes är de delegerade behörigheter som den första inloggningen ber
// om. De räcker för att skapa appregistreringen och ge den behörigheter.
var SetupScopes = []string{
	"https://graph.microsoft.com/Application.ReadWrite.All",
	"https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All",
	"https://graph.microsoft.com/Directory.Read.All",
	"https://graph.microsoft.com/User.Read",
}

var tenantRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.onmicrosoft\.com$`)

// ValidTenantDomain kontrollerar att s ser ut som foretaget.onmicrosoft.com.
func ValidTenantDomain(s string) error {
	if !tenantRE.MatchString(strings.ToLower(strings.TrimSpace(s))) {
		return errors.New("ange tenantens namn som slutar på .onmicrosoft.com, till exempel foretaget.onmicrosoft.com")
	}
	return nil
}

// TenantID slår upp tenantens ID från dess namn (foretaget.onmicrosoft.com).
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
		return "", fmt.Errorf("kan inte nå Microsofts inloggning: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("tenanten %s finns inte hos Microsoft", tenant)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("inloggningen hos Microsoft svarade %s", resp.Status)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", err
	}
	// Issuer är https://login.microsoftonline.com/{tenant-id}/v2.0.
	parts := strings.Split(strings.TrimSuffix(doc.Issuer, "/"), "/")
	if len(parts) < 2 || len(parts[len(parts)-2]) != 36 {
		return "", fmt.Errorf("oväntat svar från Microsofts inloggning: %q", doc.Issuer)
	}
	return parts[len(parts)-2], nil
}

// tokenResponse är svaret från tokenändpunkten.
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
		return nil, 0, fmt.Errorf("kan inte nå Microsofts inloggning: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	var t tokenResponse
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("oväntat svar från Microsofts inloggning (%s)", resp.Status)
	}
	return &t, resp.StatusCode, nil
}

// DeviceLogin är en pågående inloggning med enhetskod.
type DeviceLogin struct {
	// UserCode skrivs in på VerificationURI av den som loggar in.
	UserCode        string
	VerificationURI string
	Expires         time.Time

	hc         *http.Client
	tokenURL   string
	clientID   string
	deviceCode string
	interval   time.Duration
}

// StartDeviceLogin börjar en inloggning med enhetskod mot tenanten.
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
		return nil, fmt.Errorf("kan inte nå Microsofts inloggning: %w", err)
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
		return nil, fmt.Errorf("oväntat svar från Microsofts inloggning (%s)", resp.Status)
	}
	if resp.StatusCode != http.StatusOK || r.DeviceCode == "" {
		return nil, fmt.Errorf("kunde inte starta inloggningen hos Microsoft: %s %s", r.Error, firstLine(r.Description))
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

// ErrLoginExpired betyder att ingen loggade in innan koden gick ut.
var ErrLoginExpired = errors.New("inloggningskoden gick ut innan någon loggade in")

// Wait väntar tills inloggningen är klar och ger en åtkomsttoken.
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
				return "", errors.New("inloggningen hos Microsoft gav ingen token")
			}
			return t.AccessToken, nil
		case "authorization_pending":
		case "slow_down":
			d.interval += 5 * time.Second
		case "expired_token", "code_expired":
			return "", ErrLoginExpired
		case "authorization_declined", "access_denied":
			return "", errors.New("inloggningen avbröts")
		default:
			return "", fmt.Errorf("inloggningen misslyckades: %s %s", t.Error, firstLine(t.Description))
		}
		if err := sleep(ctx, d.interval); err != nil {
			return "", err
		}
	}
}

// StaticToken ger alltid samma token.
func StaticToken(tok string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return tok, nil }
}

// AppCredentials är dirigentens egen appregistrering i tenanten.
type AppCredentials struct {
	TenantID string
	ClientID string
	Secret   string
}

// TokenSource ger appens token (klientuppgifter) och förnyar den i tid.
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
			return "", fmt.Errorf("appen kunde inte logga in i tenanten: %s %s", t.Error, firstLine(t.Description))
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
