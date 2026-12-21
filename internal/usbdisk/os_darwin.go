package usbdisk

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// List ger de externa fysiska diskarna.
func List() ([]Disk, error) {
	out, err := exec.Command("diskutil", "list", "-plist", "external", "physical").Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil list: %w", err)
	}
	ids, err := ParseDiskutilList(out)
	if err != nil {
		return nil, err
	}
	var disks []Disk
	for _, id := range ids {
		out, err := exec.Command("diskutil", "info", "-plist", id).Output()
		if err != nil {
			continue
		}
		if d, ok, err := ParseDiskutilInfo(out); err == nil && ok {
			disks = append(disks, d)
		}
	}
	return disks, nil
}

// Open avmonterar disken och öppnar den råa enheten för skrivning.
func Open(d Disk) (*os.File, error) {
	if o, err := exec.Command("diskutil", "unmountDisk", "force", "/dev/"+d.ID).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("avmontera %s: %s", d.ID, strings.TrimSpace(string(o)))
	}
	return os.OpenFile(d.Path, os.O_WRONLY, 0)
}

// Done matar ut disken när imagen är skriven.
func Done(d Disk) error {
	_ = exec.Command("diskutil", "eject", "/dev/"+d.ID).Run()
	return nil
}
