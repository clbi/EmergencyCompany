// Package dirclient är dirigentens klient mot katalogens admin-API.
package dirclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// Error är ett fel från katalogen.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// IsNotFound säger om felet betyder att objektet inte finns.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// Client pratar med katalogens admin-API.
type Client struct {
	base string
	http *http.Client
}

// New skapar en klient mot baseURL, till exempel https://10.20.0.5:7389.
func New(baseURL string, tlsConfig *tls.Config) *Client {
	return &Client{base: baseURL, http: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}}
}

// Users listar användare.
func (c *Client) Users(ctx context.Context) ([]ldap.User, error) {
	var out []ldap.User
	return out, c.do(ctx, http.MethodGet, "/v1/users", nil, &out)
}

// PutUser skapar eller uppdaterar en användare.
func (c *Client) PutUser(ctx context.Context, u ldap.User) (ldap.User, error) {
	var out ldap.User
	u.PasswordHash = ""
	return out, c.do(ctx, http.MethodPut, "/v1/users/"+url.PathEscape(u.UID), u, &out)
}

// SetPassword sätter en användares lösenord.
func (c *Client) SetPassword(ctx context.Context, uid, password string) error {
	return c.do(ctx, http.MethodPut, "/v1/users/"+url.PathEscape(uid)+"/password", map[string]string{"password": password}, nil)
}

// DeleteUser tar bort en användare.
func (c *Client) DeleteUser(ctx context.Context, uid string) error {
	return c.do(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(uid), nil, nil)
}

// Groups listar grupper.
func (c *Client) Groups(ctx context.Context) ([]ldap.Group, error) {
	var out []ldap.Group
	return out, c.do(ctx, http.MethodGet, "/v1/groups", nil, &out)
}

// PutGroup skapar eller uppdaterar en grupp.
func (c *Client) PutGroup(ctx context.Context, g ldap.Group) (ldap.Group, error) {
	var out ldap.Group
	return out, c.do(ctx, http.MethodPut, "/v1/groups/"+url.PathEscape(g.CN), g, &out)
}

// DeleteGroup tar bort en grupp.
func (c *Client) DeleteGroup(ctx context.Context, cn string) error {
	return c.do(ctx, http.MethodDelete, "/v1/groups/"+url.PathEscape(cn), nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("kunde inte nå katalogen: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &Error{Status: resp.StatusCode, Message: e.Error}
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
