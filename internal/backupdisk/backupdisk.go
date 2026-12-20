// Package backupdisk listar USB-diskar på en värd och förbereder dem som
// backupdiskar (ADR 0014): ett ext4-filsystem med etiketten EC-BACKUP-<n>
// och en markeringsfil som backuplagret känner igen.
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

// LabelPrefix är början på backupdiskarnas etikett.
const LabelPrefix = "EC-BACKUP-"

// MarkerFile och Marker är samma som backuplagret läser
// (internal/services/backuplager).
const MarkerFile = "ec-backupdisk.json"

// Marker beskriver en förberedd backupdisk.
type Marker struct {
	Label    string    `json:"label"`
	Prepared time.Time `json:"prepared"`
}

// Disk är en USB-disk på värden.
type Disk struct {
	Device string `json:"device"` // till exempel /dev/sdb
	Size   int64  `json:"size"`
	Model  string `json:"model,omitempty"`
	// Label är etiketten på diskens filsystem, om det finns en.
	Label string `json:"label,omitempty"`
	// Mounted är sant om disken eller någon partition är monterad.
	Mounted bool `json:"mounted"`
	// Backup är sant om disken redan är en backupdisk.
	Backup bool `json:"backup"`
}

// Runner kör ett program och ger dess utdata. Den byts ut i testerna.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec kör programmet på riktigt.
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

// List ger värdens USB-diskar.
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

// Prepare raderar disken och gör den till backupdisken label. Bara en
// USB-disk som inte är monterad, eller en backupdisk som bara är monterad
// som backupdisk, går att förbereda.
func Prepare(ctx context.Context, run Runner, device, label string) error {
	if !labelRE.MatchString(label) {
		return fmt.Errorf("ogiltig etikett %q", label)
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
		return fmt.Errorf("%s är ingen USB-disk på värden", device)
	}
	if disk.Mounted && !disk.Backup {
		return fmt.Errorf("%s används (är monterad) och raderas inte", device)
	}
	if disk.Mounted {
		// En gammal backupdisk som sitter i: ta loss den först.
		if _, err := run(ctx, "systemctl", "stop", "ec-backupdisk@"+filepath.Base(device)+".service"); err != nil {
			return err
		}
		_, _ = run(ctx, "umount", "-l", "/run/emergencycompany/backupdisk")
	}
	if _, err := run(ctx, "wipefs", "-a", device); err != nil {
		return err
	}
	// Hela disken blir ett filsystem, utan partitionstabell; udev ser
	// etiketten direkt på disken.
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
	// Låt udev montera den som backupdisk.
	_, _ = run(ctx, "udevadm", "trigger", "--action=add", device)
	return nil
}
