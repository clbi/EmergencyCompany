// Package installer installerar EmergencyCompany från USB-minnet till en
// maskins disk, i rollen dirigent eller värd.
//
// Installationen kopierar USB-minnets partitioner block för block till
// måldisken. Det fungerar eftersom live-systemet kör med skrivskyddad rot, så
// att det som kopieras inte ändras under tiden. Därefter monteras målets
// rotfilsystem och roll, nätverk och värdnamn skrivs in.
package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Disk är en blockenhet som kan väljas som mål.
type Disk struct {
	Name      string // till exempel sda eller nvme0n1
	SizeBytes int64
	Model     string
	Removable bool
}

// Dev är enhetens sökväg.
func (d Disk) Dev() string { return "/dev/" + d.Name }

func (d Disk) String() string {
	s := fmt.Sprintf("%s  %s", d.Dev(), HumanSize(d.SizeBytes))
	if d.Model != "" {
		s += "  " + d.Model
	}
	if d.Removable {
		s += "  (flyttbar)"
	}
	return s
}

// HumanSize formaterar en storlek i byte.
func HumanSize(b int64) string {
	const unit = 1000
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "kMGTPE"[exp])
}

// ListDisks läser hela diskar från sysRoot (normalt /sys) och utelämnar
// exclude (USB-minnet som systemet körs från) och virtuella enheter.
func ListDisks(sysRoot, exclude string) ([]Disk, error) {
	entries, err := os.ReadDir(filepath.Join(sysRoot, "block"))
	if err != nil {
		return nil, err
	}
	var out []Disk
	for _, e := range entries {
		name := e.Name()
		if name == exclude || skipDevice(name) {
			continue
		}
		dir := filepath.Join(sysRoot, "block", name)
		sectors := readInt(filepath.Join(dir, "size"))
		if sectors == 0 {
			continue
		}
		if readInt(filepath.Join(dir, "ro")) == 1 {
			continue
		}
		out = append(out, Disk{
			Name:      name,
			SizeBytes: sectors * 512,
			Model:     strings.TrimSpace(readString(filepath.Join(dir, "device", "model"))),
			Removable: readInt(filepath.Join(dir, "removable")) == 1,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func skipDevice(name string) bool {
	for _, p := range []string{"loop", "ram", "zram", "sr", "dm-", "md", "nbd", "fd"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Partition är en partition på en disk, i sektorer om 512 byte.
type Partition struct {
	Name    string
	Number  int
	Start   int64
	Sectors int64
}

// Partitions läser diskens partitioner från sysRoot.
func Partitions(sysRoot, disk string) ([]Partition, error) {
	dir := filepath.Join(sysRoot, "block", disk)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Partition
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(p, "partition")); err != nil {
			continue
		}
		out = append(out, Partition{
			Name:    e.Name(),
			Number:  int(readInt(filepath.Join(p, "partition"))),
			Start:   readInt(filepath.Join(p, "start")),
			Sectors: readInt(filepath.Join(p, "size")),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

// UsedBytes är hur mycket av disken som måste kopieras: fram till slutet av
// sista partitionen.
func UsedBytes(parts []Partition) int64 {
	var end int64
	for _, p := range parts {
		end = max(end, p.Start+p.Sectors)
	}
	return end * 512
}

// PartitionDev ger sökvägen till partition n på disk, med p-infix för
// enheter vars namn slutar på en siffra (nvme0n1p1, mmcblk0p1).
func PartitionDev(disk string, n int) string {
	if disk != "" && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("/dev/%sp%d", disk, n)
	}
	return fmt.Sprintf("/dev/%s%d", disk, n)
}

// DiskOf ger hela disken som en partition (till exempel sdb2) ligger på.
func DiskOf(sysRoot, part string) (string, error) {
	link, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "block", part))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(link, "partition")); err != nil {
		return part, nil // redan en hel disk
	}
	return filepath.Base(filepath.Dir(link)), nil
}

func readString(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func readInt(p string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(readString(p)), 10, 64)
	return n
}
