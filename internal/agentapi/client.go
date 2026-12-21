package agentapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Client pratar med en värdagent.
type Client struct {
	base string
	http *http.Client
}

// NewClient skapar en klient mot baseURL (till exempel https://10.20.0.5:7443).
func NewClient(baseURL string, tlsConfig *tls.Config) *Client {
	return &Client{
		base: baseURL,
		http: &http.Client{
			Timeout:   10 * time.Minute, // en imagehämtning kan ta tid
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
		},
	}
}

// Info hämtar information om värden.
func (c *Client) Info(ctx context.Context) (HostInfo, error) {
	var out HostInfo
	return out, c.do(ctx, http.MethodGet, "/v1/info", nil, &out)
}

// Apply ser till att arbetslasten kör enligt specifikationen.
func (c *Client) Apply(ctx context.Context, w Workload) (WorkloadStatus, error) {
	var out WorkloadStatus
	return out, c.do(ctx, http.MethodPut, "/v1/workloads/"+url.PathEscape(w.Name), w, &out)
}

// Get hämtar en arbetslasts tillstånd.
func (c *Client) Get(ctx context.Context, name string) (WorkloadStatus, error) {
	var out WorkloadStatus
	return out, c.do(ctx, http.MethodGet, "/v1/workloads/"+url.PathEscape(name), nil, &out)
}

// List listar alla arbetslaster som värdagenten hanterar.
func (c *Client) List(ctx context.Context) ([]WorkloadStatus, error) {
	var out []WorkloadStatus
	return out, c.do(ctx, http.MethodGet, "/v1/workloads", nil, &out)
}

// Reboot startar om värden (POST /v1/reboot), i underhållsfönstret (ADR 0021).
func (c *Client) Reboot(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/reboot", nil, nil)
}

// SetLogging talar om för värden var den ska skicka sina loggar.
func (c *Client) SetLogging(ctx context.Context, l Logging) error {
	return c.do(ctx, http.MethodPut, "/v1/logging", l, nil)
}

// SetCCCP talar om för värden var den ska skicka sina CCCP-rapporter.
func (c *Client) SetCCCP(ctx context.Context, cc CCCP) error {
	return c.do(ctx, http.MethodPut, "/v1/cccp", cc, nil)
}

// PrepareMedia ber värden hämta och packa upp ett installationsmedium. Det
// sker i bakgrunden; följ det med Media.
func (c *Client) PrepareMedia(ctx context.Context, name string, req MediaRequest) (MediaStatus, error) {
	var s MediaStatus
	err := c.do(ctx, http.MethodPut, "/v1/media/"+url.PathEscape(name), req, &s)
	return s, err
}

// Media hämtar ett mediums tillstånd.
func (c *Client) Media(ctx context.Context, name string) (MediaStatus, error) {
	var s MediaStatus
	err := c.do(ctx, http.MethodGet, "/v1/media/"+url.PathEscape(name), nil, &s)
	return s, err
}

// StartBackup ber värden ta backup av sina arbetslaster. Den tas i
// bakgrunden; följ den med Backup. Pågår redan en backup blir det ett fel.
func (c *Client) StartBackup(ctx context.Context, req BackupRequest) (BackupStatus, error) {
	var s BackupStatus
	err := c.do(ctx, http.MethodPost, "/v1/backup", req, &s)
	return s, err
}

// Backup hämtar tillståndet för värdens senaste backup.
func (c *Client) Backup(ctx context.Context) (BackupStatus, error) {
	var s BackupStatus
	err := c.do(ctx, http.MethodGet, "/v1/backup", nil, &s)
	return s, err
}

// Logs hämtar en arbetslasts senaste lines loggrader.
func (c *Client) Logs(ctx context.Context, name string, lines int) (string, error) {
	var l Logs
	err := c.do(ctx, http.MethodGet, "/v1/workloads/"+url.PathEscape(name)+"/logs?lines="+strconv.Itoa(lines), nil, &l)
	return l.Text, err
}

// Restart skapar om en arbetslast med nyaste avbilden (ADR 0021).
func (c *Client) Restart(ctx context.Context, name string) (WorkloadStatus, error) {
	var s WorkloadStatus
	err := c.do(ctx, http.MethodPost, "/v1/workloads/"+url.PathEscape(name)+"/restart", nil, &s)
	return s, err
}

// Rubriker för PUT /v1/program: den signerade versionsfilen, base64-kodad.
const (
	HeaderManifest  = "X-EC-Manifest"
	HeaderSignature = "X-EC-Signature"
)

// ProgramResult är svaret på PUT /v1/program.
type ProgramResult struct {
	Version string `json:"version"`
}

// InstallProgram skickar våra program från en signerad release till
// värden, som kontrollerar signaturen själv, installerar dem och startar om
// värdagenten (ADR 0021).
func (c *Client) InstallProgram(ctx context.Context, manifest, signature []byte, programs string) (ProgramResult, error) {
	var res ProgramResult
	f, err := os.Open(programs)
	if err != nil {
		return res, err
	}
	defer func() { _ = f.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/v1/program", f)
	if err != nil {
		return res, err
	}
	req.Header.Set(HeaderManifest, base64.StdEncoding.EncodeToString(manifest))
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(signature))
	req.Header.Set("Content-Type", "application/zstd")
	resp, err := c.http.Do(req)
	if err != nil {
		return res, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var e Error
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e) == nil && e.Message != "" {
			return res, &e
		}
		return res, fmt.Errorf("värdagenten svarade %s", resp.Status)
	}
	return res, json.NewDecoder(resp.Body).Decode(&res)
}

// Remove tar bort en arbetslast.
func (c *Client) Remove(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/workloads/"+url.PathEscape(name), nil, nil)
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
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var e Error
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e) == nil && e.Message != "" {
			return &e
		}
		return fmt.Errorf("värdagenten svarade %s", resp.Status)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Restore återställer en arbetslasts data från en ögonblicksbild.
func (c *Client) Restore(ctx context.Context, req RestoreRequest) (RestoreResult, error) {
	var r RestoreResult
	err := c.do(ctx, http.MethodPost, "/v1/restore", req, &r)
	return r, err
}
