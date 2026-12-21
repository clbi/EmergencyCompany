// Package backupdisk lists USB disks on a host and prepares them as
// backup disks (ADR 0014): an ext4 file system with the label EC-BACKUP-<n>
// and a marker file that the backup store recognises.
package backupdisk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// LabelPrefix is the start of the backup disks' label.
const LabelPrefix = "EC-BACKUP-"

// MarkerFile and Marker are the same as the backup store reads
// (internal/services/backuplager).
const MarkerFile = "ec-backupdisk.json"

// Marker describes a prepared backup disk.
type Marker struct {
	Label    string    `json:"label"`
	Prepared time.Time `json:"prepared"`
}

// Disk is a USB disk on the host.
type Disk struct {
	Device string `json:"device"` // for example /dev/sdb
	Size   int64  `json:"size"`
	Model  string `json:"model,omitempty"`
	// Label is the label of the disk's file system, if there is one.
	Label string `json:"label,omitempty"`
	// Mounted is true if the disk or any partition is mounted.
	Mounted bool `json:"mounted"`
	// Backup is true if the disk already is a backup disk.
	Backup bool `json:"backup"`
}

// Runner runs a program and returns its output. It is replaced in the tests.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec runs the program for real.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

type lsblkDev struct {
	Name       string     `json:"name"`
	Path       string     `json:"path"`
	Size       int64      `json:"size"`
	Model      *string    `json:"model"`
	Label      *string    `json:"label"`
	Type       string     `json:"type"`
	Tran       *string    `json:"tran"`
	Mountpoint *string    `json:"mountpoint"`
	Children   []lsblkDev `json:"children"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (d lsblkDev) mounted() bool {
	if str(d.Mountpoint) != "" {
		return true
	}
	for _, c := range d.Children {
		if c.mounted() {
			return true
		}
	}
	return false
}

func (d lsblkDev) label() string {
	if l := str(d.Label); l != "" {
		return l
	}
	for _, c := range d.Children {
		if l := c.label(); l != "" {
			return l
		}
	}
	return ""
}

// List returns the host's USB disks.
func List(ctx context.Context, run Runner) ([]Disk, error) {
	out, err := run(ctx, "lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,MODEL,LABEL,TYPE,TRAN,MOUNTPOINT")
	if err != nil {
		return nil, err
	}
	var v struct {
		Devices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	disks := []Disk{}
	for _, d := range v.Devices {
		if d.Type != "disk" || str(d.Tran) != "usb" {
			continue
		}
		l := d.label()
		disks = append(disks, Disk{Device: d.Path, Size: d.Size, Model: str(d.Model), Label: l,
			Mounted: d.mounted(), Backup: strings.HasPrefix(l, LabelPrefix)})
	}
	return disks, nil
}

var labelRE = regexp.MustCompile(`^EC-BACKUP-[0-9]{1,4}$`)

// Prepare erases the disk and makes it the backup disk label. Only a
// USB disk that is not mounted, or a backup disk that is only mounted
// as a backup disk, can be prepared.
func Prepare(ctx context.Context, run Runner, device, label string) error {
	if !labelRE.MatchString(label) {
		return fmt.Errorf("invalid label %q", label)
	}
	disks, err := List(ctx, run)
	if err != nil {
		return err
	}
	var disk *Disk
	for i := range disks {
		if disks[i].Device == device {
			disk = &disks[i]
		}
	}
	if disk == nil {
		return fmt.Errorf("%s is not a USB disk on the host", device)
	}
	if disk.Mounted && !disk.Backup {
		return fmt.Errorf("%s is in use (mounted) and is not erased", device)
	}
	if disk.Mounted {
		// An old backup disk that is plugged in: release it first.
		if _, err := run(ctx, "systemctl", "stop", "ec-backupdisk@"+filepath.Base(device)+".service"); err != nil {
			return err
		}
		_, _ = run(ctx, "umount", "-l", "/run/emergencycompany/backupdisk")
	}
	if _, err := run(ctx, "wipefs", "-a", device); err != nil {
		return err
	}
	// The whole disk becomes one file system, without a partition table; udev sees
	// the label directly on the disk.
	if _, err := run(ctx, "mkfs.ext4", "-F", "-q", "-m", "0", "-L", label, device); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ec-backupdisk-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(dir) }()
	if _, err := run(ctx, "mount", device, dir); err != nil {
		return err
	}
	b, _ := json.Marshal(Marker{Label: label, Prepared: time.Now().UTC()})
	werr := os.WriteFile(filepath.Join(dir, MarkerFile), b, 0o644)
	if _, err := run(ctx, "umount", dir); err != nil {
		return errors.Join(werr, err)
	}
	if werr != nil {
		return werr
	}
	// Let udev mount it as a backup disk.
	_, _ = run(ctx, "udevadm", "trigger", "--action=add", device)
	return nil
}
