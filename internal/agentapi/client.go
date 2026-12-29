package agentapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/clbi/emergencycompany/internal/netconfig"
)

// ErrUnknownCall means that the host agent is older than the conductor and
// lacks what was asked for.
var ErrUnknownCall = errors.New("the host agent does not know the request; it is older than the conductor and is updated in the maintenance window")

// Client talks to a host agent.
type Client struct {
	base string
	http *http.Client
}

// NewClient creates a client against baseURL (for example https://10.20.0.5:7443).
func NewClient(baseURL string, tlsConfig *tls.Config) *Client {
	return &Client{
		base: baseURL,
		http: &http.Client{
			Timeout:   10 * time.Minute, // an image download can take time
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
		},
	}
}

// Info fetches information about the host.
func (c *Client) Info(ctx context.Context) (HostInfo, error) {
	var out HostInfo
	return out, c.do(ctx, http.MethodGet, "/v1/info", nil, &out)
}

// Apply makes sure the workload runs according to the specification.
func (c *Client) Apply(ctx context.Context, w Workload) (WorkloadStatus, error) {
	var out WorkloadStatus
	return out, c.do(ctx, http.MethodPut, "/v1/workloads/"+url.PathEscape(w.Name), w, &out)
}

// Get fetches a workload's state.
func (c *Client) Get(ctx context.Context, name string) (WorkloadStatus, error) {
	var out WorkloadStatus
	return out, c.do(ctx, http.MethodGet, "/v1/workloads/"+url.PathEscape(name), nil, &out)
}

// List lists all workloads that the host agent manages.
func (c *Client) List(ctx context.Context) ([]WorkloadStatus, error) {
	var out []WorkloadStatus
	return out, c.do(ctx, http.MethodGet, "/v1/workloads", nil, &out)
}

// Reboot restarts the host (POST /v1/reboot), in the maintenance window (ADR 0021).
func (c *Client) Reboot(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/reboot", nil, nil)
}

// SetLogging tells the host where to send its logs.
func (c *Client) SetLogging(ctx context.Context, l Logging) error {
	return c.do(ctx, http.MethodPut, "/v1/logging", l, nil)
}

// SetGuard tells the host who may pass by the web application firewall.
func (c *Client) SetGuard(ctx context.Context, g Guard) error {
	return c.do(ctx, http.MethodPut, "/v1/guard", g, nil)
}

// SetCCCP tells the host where to send its CCCP reports.
func (c *Client) SetCCCP(ctx context.Context, cc CCCP) error {
	return c.do(ctx, http.MethodPut, "/v1/cccp", cc, nil)
}

// PrepareMedia asks the host to download and unpack an installation medium. It
// happens in the background; follow it with Media.
func (c *Client) PrepareMedia(ctx context.Context, name string, req MediaRequest) (MediaStatus, error) {
	var s MediaStatus
	err := c.do(ctx, http.MethodPut, "/v1/media/"+url.PathEscape(name), req, &s)
	return s, err
}

// Media fetches a medium's state.
func (c *Client) Media(ctx context.Context, name string) (MediaStatus, error) {
	var s MediaStatus
	err := c.do(ctx, http.MethodGet, "/v1/media/"+url.PathEscape(name), nil, &s)
	return s, err
}

// StartBackup asks the host to back up its workloads. It is taken in
// the background; follow it with Backup. If a backup is already running, it is an error.
func (c *Client) StartBackup(ctx context.Context, req BackupRequest) (BackupStatus, error) {
	var s BackupStatus
	err := c.do(ctx, http.MethodPost, "/v1/backup", req, &s)
	return s, err
}

// Backup fetches the state of the host's latest backup.
func (c *Client) Backup(ctx context.Context) (BackupStatus, error) {
	var s BackupStatus
	err := c.do(ctx, http.MethodGet, "/v1/backup", nil, &s)
	return s, err
}

// Logs fetches a workload's latest lines log lines.
func (c *Client) Logs(ctx context.Context, name string, lines int) (string, error) {
	var l Logs
	err := c.do(ctx, http.MethodGet, "/v1/workloads/"+url.PathEscape(name)+"/logs?lines="+strconv.Itoa(lines), nil, &l)
	return l.Text, err
}

// Restart recreates a workload with the newest image (ADR 0021).
func (c *Client) Restart(ctx context.Context, name string) (WorkloadStatus, error) {
	var s WorkloadStatus
	err := c.do(ctx, http.MethodPost, "/v1/workloads/"+url.PathEscape(name)+"/restart", nil, &s)
	return s, err
}

// Update pulls the workload's image again and recreates the workload with it.
func (c *Client) Update(ctx context.Context, name string) (WorkloadStatus, error) {
	var s WorkloadStatus
	err := c.do(ctx, http.MethodPost, "/v1/workloads/"+url.PathEscape(name)+"/restart?pull=1", nil, &s)
	return s, err
}

// SecurityUpdates asks the host to install its security updates now (ADR 0039).
// It goes on in the background; Info shows Upgrading until it is done.
func (c *Client) SecurityUpdates(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/security-updates", nil, nil)
}

// PullResult is the answer to POST /v1/images/pull.
type PullResult struct {
	// Pending are the workloads that have a newer version waiting for a restart.
	Pending []string `json:"pending,omitempty"`
	// Error is why some images could not be pulled. The others were.
	Error string `json:"error,omitempty"`
	// Images is what was looked at (ADR 0051). Empty from an older host agent.
	Images []ImageCheck `json:"images,omitempty"`
}

// ImageCheck is a container image that the host looked for a new version of.
type ImageCheck struct {
	// Image is empty for the workloads that run on our own programs without an
	// image. They get new versions with the release.
	Image     string   `json:"image,omitempty"`
	Workloads []string `json:"workloads"`
	// Changed means that a new version was downloaded, and Error why it could
	// not be looked for.
	Changed bool   `json:"changed,omitempty"`
	Error   string `json:"error,omitempty"`
}

// PullImages asks the host to look for new versions of its container images
// now (ADR 0033). It takes a few minutes if there are any.
func (c *Client) PullImages(ctx context.Context) (PullResult, error) {
	var res PullResult
	return res, c.do(ctx, http.MethodPost, "/v1/images/pull", nil, &res)
}

// Headers for PUT /v1/program and /v1/karna: the signed version file, base64-encoded.
const (
	HeaderManifest  = "X-EC-Manifest"
	HeaderSignature = "X-EC-Signature"
)

// ProgramResult is the answer to PUT /v1/program.
type ProgramResult struct {
	Version string `json:"version"`
}

// InstallProgram sends our programs from a signed release to
// the host, which checks the signature itself, installs them and restarts
// the host agent (ADR 0021).
func (c *Client) InstallProgram(ctx context.Context, manifest, signature []byte, programs string) (ProgramResult, error) {
	var res ProgramResult
	err := c.putSigned(ctx, "/v1/program", manifest, signature, programs, &res)
	return res, err
}

// KernelResult is the answer to PUT /v1/karna.
type KernelResult struct {
	// Kernel is the installed kernel's version.
	Kernel string `json:"kernel"`
}

// InstallKernel sends the kernel from a signed release to the host, which
// checks the signature itself and puts it in place. The host then waits
// for a restart (issue #146).
func (c *Client) InstallKernel(ctx context.Context, manifest, signature []byte, kernel string) (KernelResult, error) {
	var res KernelResult
	err := c.putSigned(ctx, "/v1/karna", manifest, signature, kernel, &res)
	return res, err
}

// putSigned sends the file file with the signed version file in the headers.
func (c *Client) putSigned(ctx context.Context, path string, manifest, signature []byte, file string, out any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+path, f)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderManifest, base64.StdEncoding.EncodeToString(manifest))
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(signature))
	req.Header.Set("Content-Type", "application/zstd")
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
		if resp.StatusCode == http.StatusNotFound {
			return ErrUnknownCall
		}
		return fmt.Errorf("the host agent answered %s", resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Remove removes a workload.
func (c *Client) Remove(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/workloads/"+url.PathEscape(name), nil, nil)
}

// PurgeData deletes the data a removed workload left behind on the host (ADR 0024).
func (c *Client) PurgeData(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/workloads/"+url.PathEscape(name)+"/data", nil, nil)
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
		if resp.StatusCode == http.StatusNotFound {
			return ErrUnknownCall
		}
		return fmt.Errorf("the host agent answered %s", resp.Status)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Restore restores a workload's data from a snapshot.
func (c *Client) Restore(ctx context.Context, req RestoreRequest) (RestoreResult, error) {
	var r RestoreResult
	err := c.do(ctx, http.MethodPost, "/v1/restore", req, &r)
	return r, err
}

// Firewall gives the firewall's actual state on the host. An older host agent
// answers 404.
func (c *Client) Firewall(ctx context.Context) (Firewall, error) {
	var f Firewall
	err := c.do(ctx, http.MethodGet, "/v1/brandvagg", nil, &f)
	return f, err
}

// Network gives the host's network settings.
func (c *Client) Network(ctx context.Context) (NetworkStatus, error) {
	var s NetworkStatus
	err := c.do(ctx, http.MethodGet, "/v1/network", nil, &s)
	return s, err
}

// SetNetwork changes the host's network settings. The host answers first and
// changes a moment later. The old settings come back after keep unless
// ConfirmNetwork is called, which shows that the host is reached on the new ones.
func (c *Client) SetNetwork(ctx context.Context, n netconfig.Network, keep time.Duration) error {
	return c.do(ctx, http.MethodPut, "/v1/network", NetworkRequest{Network: n, KeepSeconds: int(keep / time.Second)}, nil)
}

// ConfirmNetwork keeps the host's new network settings.
func (c *Client) ConfirmNetwork(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/network/confirm", nil, nil)
}

// RevertNetwork puts the host's old network settings back.
func (c *Client) RevertNetwork(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/network/revert", nil, nil)
}

// InternetTest asks the host to test its way out to the internet through the
// card wan. It can take up to half a minute.
func (c *Client) InternetTest(ctx context.Context, wan string) (InternetTest, error) {
	var t InternetTest
	err := c.do(ctx, http.MethodPost, "/v1/internet-test", InternetTestRequest{WAN: wan}, &t)
	return t, err
}
