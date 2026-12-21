package usbdisk

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const lsblkCols = "NAME,PATH,SIZE,TRAN,RM,HOTPLUG,MODEL,TYPE,RO,MOUNTPOINT"

// List ger USB-minnena och de flyttbara diskarna.
func List() ([]Disk, error) {
	out, err := exec.Command("lsblk", "-J", "-b", "-o", lsblkCols).Output()
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	return ParseLsblk(out)
}

// Open avmonterar diskens partitioner och öppnar den för skrivning.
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
			return nil, fmt.Errorf("%s används av den här datorn (%s)", d.Path, m)
		}
		if o, err := exec.Command("umount", m).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("avmontera %s: %s", m, strings.TrimSpace(string(o)))
		}
	}
	return os.OpenFile(d.Path, os.O_WRONLY|os.O_EXCL, 0)
}

// Done körs när imagen är skriven.
func Done(d Disk) error {
	_ = exec.Command("sync").Run()
	return nil
}
