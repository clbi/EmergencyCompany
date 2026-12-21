package agentapi

import (
	"context"
	"net/http"
)

// Disk is a USB disk on the host (ADR 0014).
type Disk struct {
	Device  string `json:"device"`
	Size    int64  `json:"size"`
	Model   string `json:"model,omitempty"`
	Label   string `json:"label,omitempty"`
	Mounted bool   `json:"mounted"`
	Backup  bool   `json:"backup"`
}

// PrepareDisk asks the host to erase a USB disk and make it a backup disk.
type PrepareDisk struct {
	Device string `json:"device"`
	Label  string `json:"label"`
}

// Disks lists the host's USB disks.
func (c *Client) Disks(ctx context.Context) ([]Disk, error) {
	var d []Disk
	err := c.do(ctx, http.MethodGet, "/v1/disks", nil, &d)
	return d, err
}

// PrepareDisk erases the disk and makes it a backup disk.
func (c *Client) PrepareDisk(ctx context.Context, p PrepareDisk) error {
	return c.do(ctx, http.MethodPost, "/v1/disks/prepare", p, nil)
}
