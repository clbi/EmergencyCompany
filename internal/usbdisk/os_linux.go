package usbdisk

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const lsblkCols = "NAME,PATH,SIZE,TRAN,RM,HOTPLUG,MODEL,TYPE,RO,MOUNTPOINT"

// List returns the USB sticks and the removable disks.
func List() ([]Disk, error) {
	out, err := exec.Command("lsblk", "-J", "-b", "-o", lsblkCols).Output()
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	return ParseLsblk(out)
}

// Open unmounts the disk's partitions and opens it for writing.
func Open(d Disk) (*os.File, error) {
	out, err := exec.Command("lsblk", "-J", "-o", "NAME,MOUNTPOINT", d.Path).Output()
	if err != nil {
		return nil, fmt.Errorf("lsblk %s: %w", d.Path, err)
	}
	mounts, err := LsblkMounts(out)
	if err != nil {
		return nil, err
	}
	for _, m := range mounts {
		if systemMounts[m] {
			return nil, fmt.Errorf("%s is used by this computer (%s)", d.Path, m)
		}
		if o, err := exec.Command("umount", m).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("avmontera %s: %s", m, strings.TrimSpace(string(o)))
		}
	}
	return os.OpenFile(d.Path, os.O_WRONLY|os.O_EXCL, 0)
}

// Done runs when the image is written.
func Done(d Disk) error {
	_ = exec.Command("sync").Run()
	return nil
}
