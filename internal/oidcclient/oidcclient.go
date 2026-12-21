// Package oidcclient is a small OpenID Connect client (authorization code
// with PKCE) that the conductor uses to sign in technicians via the
// identity service. Only RS256-signed ID tokens are accepted.
package oidcclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config describes the client.
type Config struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"clientID"`
	ClientSecret string `json:"clientSecret"`
	RedirectURL  string `json:"redirectURL"`
	// Scopes besides openid, for example profile and groups.
	Scopes []string `json:"scopes,omitempty"`
}

// Client talks to an OIDC provider.
type Client struct {
	cfg  Config
	http *http.Client

	mu   sync.Mutex
	disc *discovery
	keys map[string]*rsa.PublicKey
}

type discovery struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

// New creates a client. httpClient decides which certificates are trusted.
func New(cfg Config, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, http: httpClient}
}

func (c *Client) discover(ctx context.Context) (*discovery, error) {
	c.mu.Lock()
	d := c.disc
	c.mu.Unlock()
	if d != nil {
		return d, nil
	}
	d = &discovery{}
	if err := c.getJSON(ctx, strings.TrimSuffix(c.cfg.Issuer, "/")+"/.well-known/openid-configuration", d); err != nil {
		return nil, err
	}
	if d.Issuer != c.cfg.Issuer {
		return nil, fmt.Errorf("the provider states issuer %q, expected %q", d.Issuer, c.cfg.Issuer)
	}
	c.mu.Lock()
	c.disc = d
	c.mu.Unlock()
	return d, nil
}

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// Flow is a started sign-in. Keep it (for example in a short-lived
// cookie session) until the user comes back.
type Flow struct {
	State    string
	Nonce    string
	Verifier string
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start gives the address the user should be sent to.
func (c *Client) Start(ctx context.Context) (string, Flow, error) {
	d, err := c.discover(ctx)
	if err != nil {
		return "", Flow{}, err
	}
	f := Flow{State: random(), Nonce: random(), Verifier: random()}
	sum := sha256.Sum256([]byte(f.Verifier))
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.cfg.ClientID},
		"redirect_uri":          {c.cfg.RedirectURL},
		"scope":                 {strings.Join(append([]string{"openid"}, c.cfg.Scopes...), " ")},
		"state":                 {f.State},
		"nonce":                 {f.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(d.AuthURL, "?") {
		sep = "&"
	}
	return d.AuthURL + sep + v.Encode(), f, nil
}

// Claims are the ID token's contents.
type Claims map[string]any

// String fetches a string claim.
func (c Claims) String(k string) string { s, _ := c[k].(string); return s }

// Strings fetches a list of strings, for example groups.
func (c Claims) Strings(k string) []string {
	arr, _ := c[k].([]any)
	var out []string
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Finish exchanges the code for tokens and verifies the ID token.
func (c *Client) Finish(ctx context.Context, f Flow, query url.Values) (Claims, error) {
	if e := query.Get("error"); e != "" {
		return nil, fmt.Errorf("the sign-in was cancelled: %s %s", e, query.Get("error_description"))
	}
	if query.Get("state") == "" || query.Get("state") != f.State {
		return nil, errors.New("wrong state, start the sign-in over")
	}
	d, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {query.Get("code")},
		"redirect_uri": {c.cfg.RedirectURL}, "code_verifier": {f.Verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || tok.IDToken == "" {
		return nil, fmt.Errorf("the token exchange failed: %s %s", tok.Error, tok.Desc)
	}
	claims, err := c.verify(ctx, tok.IDToken)
	if err != nil {
		return nil, err
	}
	if claims.String("nonce") != f.Nonce {
		return nil, errors.New("wrong nonce in the ID token")
	}
	return claims, nil
}

func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	k := c.keys[kid]
	c.mu.Unlock()
	if k != nil {
		return k, nil
	}
	d, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kty, Kid, N, E string
		} `json:"keys"`
	}
	if err := c.getJSON(ctx, d.JWKSURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, j := range set.Keys {
		if j.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(j.N)
		e, err2 := base64.RawURLEncoding.DecodeString(j.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	c.mu.Lock()
	c.keys = keys
	c.mu.Unlock()
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown key %q", kid)
}

func (c *Client) verify(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid ID token")
	}
	var header struct{ Alg, Kid string }
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &header) != nil || header.Alg != "RS256" {
		return nil, errors.New("the ID token must be RS256")
	}
	key, err := c.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid signature")
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig); err != nil {
		return nil, errors.New("invalid signature")
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid ID token")
	}
	var claims Claims
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, errors.New("invalid ID token")
	}
	exp, _ := claims["exp"].(float64)
	switch {
	case claims.String("iss") != c.cfg.Issuer:
		return nil, errors.New("wrong issuer in the ID token")
	case !audience(claims["aud"], c.cfg.ClientID):
		return nil, errors.New("the ID token was not issued to this client")
	case int64(exp) < time.Now().Unix():
		return nil, errors.New("the ID token has expired")
	}
	return claims, nil
}

func audience(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, v := range a {
			if v == want {
				return true
			}
		}
	}
	return false
}
