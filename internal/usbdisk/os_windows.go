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

// List ger USB-diskarna.
func List() ([]Disk, error) {
	out, err := powershell(WindowsListCommand)
	if err != nil {
		return nil, fmt.Errorf("Get-Disk: %w", err)
	}
	return ParseWindows(out)
}

// Open tar bort diskens partitioner, så att Windows släpper dess volymer, och
// öppnar den för skrivning.
func Open(d Disk) (*os.File, error) {
	// Clear-Disk misslyckas på en disk utan partitionstabell, som redan är
	// tom; då kontrolleras att den verkligen saknar partitioner.
	cmd := fmt.Sprintf(`$ErrorActionPreference='Stop'; try { Clear-Disk -Number %s -RemoveData -RemoveOEM -Confirm:$false } catch { if ((Get-Disk -Number %s).PartitionStyle -ne 'RAW') { throw } }`, d.ID, d.ID)
	if o, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("tömma disk %s: %s", d.ID, strings.TrimSpace(string(o)))
	}
	return os.OpenFile(d.Path, os.O_RDWR, 0)
}

// Done låter Windows läsa in den nya partitionstabellen.
func Done(d Disk) error {
	_, _ = powershell("Update-Disk -Number " + d.ID)
	return nil
}
