package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Installer utför installationen. Fälten går att byta ut i tester.
type Installer struct {
	SysRoot string // normalt /sys
	// Run kör ett kommando.
	Run func(ctx context.Context, name string, args ...string) error
	// Progress anropas med kopierade och totala byte.
	Progress func(done, total int64)
}

// BootDisk tar reda på vilken disk systemet startade från, genom att se var
// rotfilsystemet ligger.
func BootDisk(ctx context.Context, sysRoot string) (string, error) {
	out, err := exec.CommandContext(ctx, "findmnt", "-nvo", "SOURCE", "/").Output()
	if err != nil {
		return "", fmt.Errorf("hitta rotfilsystemet: %w", err)
	}
	src := strings.TrimPrefix(strings.TrimSpace(string(out)), "/dev/")
	if src == "" || strings.ContainsAny(src, "/[") {
		return "", fmt.Errorf("oväntad rotenhet %q", src)
	}
	return DiskOf(sysRoot, src)
}

// ErrSource betyder att installationen avbröts för att källan inte gick att
// läsa, till exempel att hämtningen av en ny version misslyckades. Måldisken
// kan då installeras om från USB-minnet.
var ErrSource = errors.New("kunde inte läsa källan")

// Source är det som skrivs till måldisken: USB-minnet eller en nyare image
// från internet. Om Source har en metod Finish() error anropas den när alla
// Size byte är skrivna, och installationen avbryts om den ger ett fel.
type Source struct {
	R    io.Reader
	Size int64
	Name string // för felmeddelanden
}

// Install kopierar startdisken till target och skriver in konfigurationen.
func (in *Installer) Install(ctx context.Context, bootDisk, target string, cfg Config) error {
	if bootDisk == target {
		return errors.New("kan inte installera på USB-minnet som systemet körs från")
	}
	parts, err := Partitions(in.SysRoot, bootDisk)
	if err != nil {
		return err
	}
	if len(parts) == 0 {
		return errors.New("startdisken har inga partitioner")
	}
	from, err := os.Open("/dev/" + bootDisk)
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	return in.InstallFrom(ctx, Source{R: from, Size: UsedBytes(parts), Name: "/dev/" + bootDisk}, bootDisk, target, cfg)
}

// InstallFrom skriver src till target och skriver in konfigurationen.
func (in *Installer) InstallFrom(ctx context.Context, src Source, bootDisk, target string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if bootDisk == target {
		return errors.New("kan inte installera på USB-minnet som systemet körs från")
	}
	if err := in.copy(ctx, src, "/dev/"+target); err != nil {
		return err
	}
	// Flytta GPT:ns reservhuvud till slutet av den (större) måldisken och läs
	// om partitionstabellen.
	if err := in.Run(ctx, "sfdisk", "--relocate", "gpt-bak-std", "/dev/"+target); err != nil {
		return err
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
	// Lägg till en startpost i firmware så att maskinen startar från disken
	// även om den inte letar efter \EFI\BOOT\BOOTX64.EFI själv. Firmware
	// som inte går att skriva till är inget fel; den brukar hitta disken ändå.
	_ = in.Run(ctx, "efibootmgr", "--create", "--disk", "/dev/"+target, "--part", "1",
		"--label", "EmergencyCompany", "--loader", `\EFI\systemd\systemd-bootx64.efi`)
	return nil
}

// rootPartition hittar rotpartitionen på target via GPT-typen.
func (in *Installer) rootPartition(ctx context.Context, target string) (string, error) {
	out, err := exec.CommandContext(ctx, "lsblk", "-nlo", "PATH,PARTTYPE", "/dev/"+target).Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		// root-x86-64 enligt Discoverable Partitions Specification.
		if len(f) == 2 && strings.EqualFold(f[1], "4f68bce3-e8cd-4db1-96e7-fbcaf984b709") {
			return f[0], nil
		}
	}
	return "", errors.New("hittade ingen rotpartition på måldisken")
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
				return fmt.Errorf("skriva till %s: %w", dst, werr)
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
