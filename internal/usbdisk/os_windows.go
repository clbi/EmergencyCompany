package usbdisk

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func powershell(cmd string) ([]byte, error) {
	return exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).Output()
}

// List returns the USB disks.
func List() ([]Disk, error) {
	out, err := powershell(WindowsListCommand)
	if err != nil {
		return nil, fmt.Errorf("Get-Disk: %w", err)
	}
	return ParseWindows(out)
}

// Open removes the disk's partitions, so that Windows releases its volumes, and
// opens it for writing.
func Open(d Disk) (*os.File, error) {
	// Clear-Disk fails on a disk without a partition table, which is already
	// empty; then it is checked that it really has no partitions.
	cmd := fmt.Sprintf(`$ErrorActionPreference='Stop'; try { Clear-Disk -Number %s -RemoveData -RemoveOEM -Confirm:$false } catch { if ((Get-Disk -Number %s).PartitionStyle -ne 'RAW') { throw } }`, d.ID, d.ID)
	if o, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("clear disk %s: %s", d.ID, strings.TrimSpace(string(o)))
	}
	return os.OpenFile(d.Path, os.O_RDWR, 0)
}

// Done lets Windows read the new partition table.
func Done(d Disk) error {
	_, _ = powershell("Update-Disk -Number " + d.ID)
	return nil
}
