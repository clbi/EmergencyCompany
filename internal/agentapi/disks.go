package agentapi

import (
	"context"
	"net/http"
)

// Disk är en USB-disk på värden (ADR 0014).
type Disk struct {
	Device  string `json:"device"`
	Size    int64  `json:"size"`
	Model   string `json:"model,omitempty"`
	Label   string `json:"label,omitempty"`
	Mounted bool   `json:"mounted"`
	Backup  bool   `json:"backup"`
}

// PrepareDisk ber värden radera en USB-disk och göra den till backupdisk.
type PrepareDisk struct {
	Device string `json:"device"`
	Label  string `json:"label"`
}

// Disks listar värdens USB-diskar.
func (c *Client) Disks(ctx context.Context) ([]Disk, error) {
	var d []Disk
	err := c.do(ctx, http.MethodGet, "/v1/disks", nil, &d)
	return d, err
}

// PrepareDisk raderar disken och gör den till backupdisk.
func (c *Client) PrepareDisk(ctx context.Context, p PrepareDisk) error {
	return c.do(ctx, http.MethodPost, "/v1/disks/prepare", p, nil)
}
