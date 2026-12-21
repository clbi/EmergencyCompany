// Package installer installs EmergencyCompany from the USB stick to a
// machine's disk, in the role of conductor or host.
//
// The installation copies the USB stick's partitions block by block to the
// target disk. That works because the live system runs with a read-only root,
// so what is copied does not change meanwhile. Then the target's root file
// system is mounted and the role, network and hostname are written in.
package installer

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Disk is a block device that can be chosen as the target.
type Disk struct {
	Name      string // for example sda or nvme0n1
	SizeBytes int64
	Model     string
	Removable bool
}

// Dev is the device's path.
func (d Disk) Dev() string { return "/dev/" + d.Name }

func (d Disk) String() string {
	s := fmt.Sprintf("%s  %s", d.Dev(), HumanSize(d.SizeBytes))
	if d.Model != "" {
		s += "  " + d.Model
	}
	if d.Removable {
		s += "  (removable)"
	}
	return s
}

// HumanSize formats a size in bytes.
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

// ListDisks reads whole disks from sysRoot (normally /sys) and leaves out
// exclude (the USB stick the system runs from) and virtual devices.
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

// Partition is a partition on a disk, in sectors of 512 bytes.
type Partition struct {
	Name    string
	Number  int
	Start   int64
	Sectors int64
}

// Partitions reads the disk's partitions from sysRoot.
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

// UsedBytes is how much of the disk must be copied: up to the end of the last
// partition.
func UsedBytes(parts []Partition) int64 {
	var end int64
	for _, p := range parts {
		end = max(end, p.Start+p.Sectors)
	}
	return end * 512
}

// PartitionDev gives the path to partition n on disk, with a p infix for
// devices whose name ends in a digit (nvme0n1p1, mmcblk0p1).
func PartitionDev(disk string, n int) string {
	if disk != "" && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("/dev/%sp%d", disk, n)
	}
	return fmt.Sprintf("/dev/%s%d", disk, n)
}

// DiskOf gives the whole disk a partition (for example sdb2) is on.
func DiskOf(sysRoot, part string) (string, error) {
	link, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "block", part))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(link, "partition")); err != nil {
		return part, nil // already a whole disk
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
