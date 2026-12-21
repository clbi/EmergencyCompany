// Package m365 configures a Microsoft 365 tenant via Microsoft Graph:
// its own app registration, the company's domain, users from the directory with
// licences and Teams (with SharePoint site) per group.
//
// The tenant and the licences are obtained by a human. Everything after that is done here.
package m365

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Default addresses of Microsoft's services.
const (
	LoginURL = "https://login.microsoftonline.com"
	GraphURL = "https://graph.microsoft.com/v1.0"
	// GraphAppID is Microsoft Graph's app ID, which the app's permissions apply to.
	GraphAppID = "00000003-0000-0000-c000-000000000000"
)

// Client anropar Microsoft Graph.
type Client struct {
	HTTP *http.Client
	// Graph is the base URL, normally GraphURL.
	Graph string
	// Token gives an access token for every call.
	Token func(ctx context.Context) (string, error)
	// Sleep waits between retries; nil means an ordinary wait.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Error is an error from Graph.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("microsoft graph answered %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("microsoft graph: %s (%d %s)", e.Message, e.Status, e.Code)
}

// IsNotFound is true if Graph answered 404.
func IsNotFound(err error) bool { return statusIs(err, http.StatusNotFound) }

func statusIs(err error, code int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == code
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) url(path string) string {
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		return path
	}
	base := c.Graph
	if base == "" {
		base = GraphURL
	}
	return strings.TrimSuffix(base, "/") + path
}

// ref is an @odata.bind reference to a directory object.
func (c *Client) ref(id string) string { return c.url("/directoryObjects/" + id) }

// Do makes a call. in and out may be nil. Answers 429 and 503 are retried
// after the time Graph gives.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.Token(ctx)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, c.url(path), bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("cannot reach Microsoft Graph: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < 5 {
			wait := 5 * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s < 300 {
				wait = time.Duration(s) * time.Second
			}
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode >= 300 {
			var e struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.Unmarshal(b, &e)
			return &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
		}
		if out != nil && len(b) > 0 {
			return json.Unmarshal(b, out)
		}
		return nil
	}
}

// list fetches all pages of a collection.
func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var all []T
	for path != "" {
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := c.Do(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		path = page.NextLink
	}
	return all, nil
}

// odataString quotes a string in a $filter expression.
func odataString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// List fetches all pages of a collection, for example "/users?$select=id".
func List[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	return list[T](ctx, c, path)
}
