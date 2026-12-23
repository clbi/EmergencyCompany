package installer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Installer performs the installation. The fields can be replaced in tests.
type Installer struct {
	SysRoot string // normally /sys
	// Run runs a command.
	Run func(ctx context.Context, name string, args ...string) error
	// Progress is called with the copied and total bytes.
	Progress func(done, total int64)
	// Log is called with a line about something worth telling the technician.
	Log func(line string)
}

// BootDisk finds out which disk the system booted from, by looking at where
// the root file system is.
func BootDisk(ctx context.Context, sysRoot string) (string, error) {
	out, err := exec.CommandContext(ctx, "findmnt", "-nvo", "SOURCE", "/").Output()
	if err != nil {
		return "", fmt.Errorf("find the root file system: %w", err)
	}
	src := strings.TrimPrefix(strings.TrimSpace(string(out)), "/dev/")
	if src == "" || strings.ContainsAny(src, "/[") {
		return "", fmt.Errorf("unexpected root device %q", src)
	}
	return DiskOf(sysRoot, src)
}

// ErrSource means the installation stopped because the source could not be
// read, for example because downloading a new version failed. The target disk
// can then be installed again from the USB stick.
var ErrSource = errors.New("could not read the source")

// Source is what is written to the target disk: the USB stick or a newer image
// from the internet. If Source has a method Finish() error, it is called when
// all Size bytes are written, and the installation stops if it returns an
// error.
type Source struct {
	R    io.Reader
	Size int64
	Name string // for error messages
}

// Install copies the boot disk to target and writes in the configuration.
func (in *Installer) Install(ctx context.Context, bootDisk, target string, cfg Config) error {
	if bootDisk == target {
		return errors.New("cannot install on the USB stick the system runs from")
	}
	parts, err := Partitions(in.SysRoot, bootDisk)
	if err != nil {
		return err
	}
	if len(parts) == 0 {
		return errors.New("the boot disk has no partitions")
	}
	from, err := os.Open("/dev/" + bootDisk)
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	return in.InstallFrom(ctx, Source{R: from, Size: UsedBytes(parts), Name: "/dev/" + bootDisk}, bootDisk, target, cfg)
}

// InstallFrom writes src to target and writes in the configuration.
func (in *Installer) InstallFrom(ctx context.Context, src Source, bootDisk, target string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if bootDisk == target {
		return errors.New("cannot install on the USB stick the system runs from")
	}
	// What was on the disk before: the firmware's entries for it are dead once
	// it is overwritten.
	oldGUIDs, _ := partGUIDs(ctx, "/dev/"+target)
	if err := in.copy(ctx, src, "/dev/"+target); err != nil {
		return err
	}
	// Move the GPT backup header to the end of the (larger) target disk and
	// reread the partition table.
	if err := in.Run(ctx, "sfdisk", "--relocate", "gpt-bak-std", "/dev/"+target); err != nil {
		return err
	}
	if err := in.Run(ctx, "partx", "-u", "/dev/"+target); err != nil {
		return err
	}
	if err := in.Run(ctx, "udevadm", "settle"); err != nil {
		return err
	}
	// The copy has the same disk and partition GUIDs as the USB stick. With
	// both in the machine, the firmware takes the stick for the disk's boot
	// entry and hides it, and systemd-gpt-auto-generator can mount the
	// installed disk's root when booting from the stick, so the installer
	// does not start. Give the target its own GUIDs.
	parts, err := Partitions(in.SysRoot, target)
	if err != nil {
		return err
	}
	for _, args := range newGUIDCommands("/dev/"+target, parts) {
		if err := in.Run(ctx, "sfdisk", args...); err != nil {
			return fmt.Errorf("give the disk its own GUIDs: %w", err)
		}
	}
	if err := in.Run(ctx, "partx", "-u", "/dev/"+target); err != nil {
		return err
	}
	if err := in.Run(ctx, "udevadm", "settle"); err != nil {
		return err
	}
	rootPart, err := in.rootPartition(ctx, target)
	if err != nil {
		return err
	}
	mnt, err := os.MkdirTemp("", "ec-install-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(mnt) }()
	if err := in.Run(ctx, "mount", rootPart, mnt); err != nil {
		return err
	}
	werr := cfg.WriteRoot(mnt)
	uerr := in.Run(context.WithoutCancel(ctx), "umount", mnt)
	if werr != nil {
		return werr
	}
	if uerr != nil {
		return uerr
	}
	if err := in.Run(ctx, "sync"); err != nil {
		return err
	}
	// Add a boot entry in the firmware so the machine boots from the disk even
	// if it does not look for \EFI\BOOT\BOOTX64.EFI itself. Firmware that
	// cannot be written to is not an error; it usually finds the disk anyway.
	// Remove the entries left by earlier installations first.
	in.removeOldBootEntries(ctx, oldGUIDs)
	if err := in.Run(ctx, "efibootmgr", "--quiet", "--create", "--disk", "/dev/"+target, "--part", "1",
		"--label", bootLabel, "--loader", `\EFI\systemd\systemd-bootx64.efi`); err != nil {
		in.log("Could not add a boot entry in the firmware: %v", err)
	}
	return nil
}

func (in *Installer) log(format string, args ...any) {
	if in.Log != nil {
		in.Log(fmt.Sprintf(format, args...))
	}
}

// removeOldBootEntries removes the firmware's boot entries that earlier
// installations left behind, see staleBootEntries. oldGUIDs are the partitions
// the target disk had before the installation.
func (in *Installer) removeOldBootEntries(ctx context.Context, oldGUIDs map[string]bool) {
	out, err := exec.CommandContext(ctx, "efibootmgr", "--verbose").Output()
	if err != nil {
		in.log("Could not read the firmware's boot entries: %v", err)
		return
	}
	present, err := partGUIDs(ctx)
	if err != nil {
		in.log("Could not list the partitions, so only boot entries named %s are removed: %v", bootLabel, err)
	} else if len(present) == 0 {
		// The system runs from a GPT disk, so none at all means they are unknown.
		present = nil
	}
	for _, e := range staleBootEntries(parseBootEntries(string(out)), oldGUIDs, present) {
		if err := in.Run(ctx, "efibootmgr", "--quiet", "--bootnum", e.Num, "--delete-bootnum"); err != nil {
			in.log("Could not remove the old boot entry Boot%s %s: %v", e.Num, e.Label, err)
			continue
		}
		in.log("Removed the old boot entry Boot%s %s", e.Num, e.Label)
	}
}

// partGUIDs gives the GUIDs, in lower case, of the partitions on devs, or on
// all disks in the machine if devs is empty.
func partGUIDs(ctx context.Context, devs ...string) (map[string]bool, error) {
	out, err := exec.CommandContext(ctx, "lsblk", append([]string{"-nro", "PARTUUID"}, devs...)...).Output()
	if err != nil {
		return nil, err
	}
	guids := map[string]bool{}
	for _, g := range strings.Fields(string(out)) {
		guids[strings.ToLower(g)] = true
	}
	return guids, nil
}

// newGUIDCommands gives the sfdisk arguments that give dev a new random disk
// GUID and each partition a new random partition GUID.
func newGUIDCommands(dev string, parts []Partition) [][]string {
	cmds := [][]string{{"--disk-id", dev, randomGUID()}}
	for _, p := range parts {
		cmds = append(cmds, []string{"--part-uuid", dev, strconv.Itoa(p.Number), randomGUID()})
	}
	return cmds
}

// randomGUID is a random (version 4) GUID.
func randomGUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// bootLabel is the name of the firmware boot entry the installer creates.
const bootLabel = "EmergencyCompany"

// bootEntry is one of the firmware's boot entries.
type bootEntry struct {
	Num      string // four hexadecimal digits
	Label    string
	PartGUID string // the partition it boots from, in lower case; empty if it is not on a GPT disk
	Path     string // the device path
}

var (
	bootEntryRe = regexp.MustCompile(`^Boot([0-9A-Fa-f]{4})[* ] ?([^\t]*)(?:\t(.*))?$`)
	hdPathRe    = regexp.MustCompile(`(?i)HD\([0-9]+,GPT,([0-9a-f-]{36})`)
)

// parseBootEntries reads the output of efibootmgr, lines such as
// "Boot0003* EmergencyCompany\tHD(1,GPT,<GUID>,...)/File(...)".
func parseBootEntries(out string) []bootEntry {
	var entries []bootEntry
	for _, line := range strings.Split(out, "\n") {
		m := bootEntryRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		e := bootEntry{Num: m[1], Label: strings.TrimSpace(m[2]), Path: m[3]}
		if g := hdPathRe.FindStringSubmatch(e.Path); g != nil {
			e.PartGUID = strings.ToLower(g[1])
		}
		entries = append(entries, e)
	}
	return entries
}

// staleBootEntries picks the entries that earlier installations left behind:
//
//   - those the installer made, by name
//   - all entries for what was on the target disk before (oldGUIDs)
//   - entries for a partition that is no longer in the machine, if they start
//     one of the image's boot files. The firmware makes such entries itself,
//     often called "UEFI OS", for each disk with \EFI\BOOT\BOOTX64.EFI. As
//     every installation has new GUIDs, it made a new one each time.
//
// Entries for a partition in present, for example another system's disk or the
// USB stick, are kept, and so are entries without a GPT partition (network,
// firmware shell). If present is nil only the installer's own are picked.
func staleBootEntries(entries []bootEntry, oldGUIDs, present map[string]bool) []bootEntry {
	var stale []bootEntry
	for _, e := range entries {
		if e.Label == bootLabel {
			stale = append(stale, e)
			continue
		}
		if e.PartGUID == "" || present == nil || present[e.PartGUID] {
			continue
		}
		path := strings.ToLower(e.Path)
		if oldGUIDs[e.PartGUID] ||
			strings.Contains(path, `\efi\boot\bootx64.efi`) ||
			strings.Contains(path, `\efi\systemd\systemd-bootx64.efi`) {
			stale = append(stale, e)
		}
	}
	return stale
}

// rootPartition finds the root partition on target by its GPT type.
func (in *Installer) rootPartition(ctx context.Context, target string) (string, error) {
	out, err := exec.CommandContext(ctx, "lsblk", "-nlo", "PATH,PARTTYPE", "/dev/"+target).Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		// root-x86-64 per the Discoverable Partitions Specification.
		if len(f) == 2 && strings.EqualFold(f[1], "4f68bce3-e8cd-4db1-96e7-fbcaf984b709") {
			return f[0], nil
		}
	}
	return "", errors.New("found no root partition on the target disk")
}

func (in *Installer) copy(ctx context.Context, src Source, dst string) error {
	from, total := src.R, src.Size
	to, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	buf := make([]byte, 4<<20)
	var done int64
	last := time.Now()
	for done < total {
		if err := ctx.Err(); err != nil {
			_ = to.Close()
			return err
		}
		n := int64(len(buf))
		if total-done < n {
			n = total - done
		}
		r, err := io.ReadFull(from, buf[:n])
		if r > 0 {
			if _, werr := to.Write(buf[:r]); werr != nil {
				_ = to.Close()
				return fmt.Errorf("write to %s: %w", dst, werr)
			}
			done += int64(r)
		}
		if err != nil {
			_ = to.Close()
			return fmt.Errorf("%w %s: %w", ErrSource, src.Name, err)
		}
		if in.Progress != nil && (time.Since(last) > 500*time.Millisecond || done == total) {
			in.Progress(done, total)
			last = time.Now()
		}
	}
	if f, ok := src.R.(interface{ Finish() error }); ok {
		if err := f.Finish(); err != nil {
			_ = to.Close()
			return fmt.Errorf("%w %s: %w", ErrSource, src.Name, err)
		}
	}
	if err := to.Sync(); err != nil {
		_ = to.Close()
		return err
	}
	return to.Close()
}
