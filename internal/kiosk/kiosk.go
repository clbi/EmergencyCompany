// Package kiosk holds what shows the GUI on the conductor's own screen
// (ec-kiosk.service): the script that starts the browser, and the browser extension
// that leads back to the conductor from the pages that are opened there (ADR 0040).
package kiosk

import (
	"bytes"
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	unit = "ec-kiosk.service"
	lib  = "usr/lib/emergencycompany"
	// Script is the path that ec-kiosk.service starts in cage.
	Script = "/" + lib + "/ec-kiosk"
	// ExtensionDir is the directory that Script gives to Chromium.
	ExtensionDir = "/" + lib + "/kiosk-extension"
)

//go:embed files
var files embed.FS

// Install puts the script and the extension in place, and restarts the kiosk if
// they changed. The conductor does it instead of the image, so that installed
// machines get them with an update, which only replaces programs (ADR 0021).
// Machines without the kiosk (development machines) are left alone.
func Install(ctx context.Context, log *slog.Logger) {
	if _, err := os.Stat("/usr/lib/systemd/system/" + unit); err != nil {
		return
	}
	changed, err := install("/")
	if err != nil {
		log.Warn("the kiosk's files could not be installed", "error", err)
		return
	}
	if !changed {
		return
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "try-restart", "--no-block", unit).CombinedOutput(); err != nil {
		log.Warn("the kiosk could not be restarted", "error", err, "output", strings.TrimSpace(string(out)))
	}
}

// install writes the files that differ under root and reports whether any did.
func install(root string) (changed bool, err error) {
	err = fs.WalkDir(files, "files", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(path)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, "files/")
		mode := os.FileMode(0o644)
		if rest, ok := strings.CutPrefix(name, "extension/"); ok {
			name = filepath.Join(filepath.Base(ExtensionDir), rest)
		} else {
			mode = 0o755
		}
		wrote, err := put(filepath.Join(root, lib, name), b, mode)
		changed = changed || wrote
		return err
	})
	return changed, err
}

// put replaces the file at path in one step, if it differs. The kiosk's own user
// reads the files, so the modes are set whatever the umask is.
func put(path string, b []byte, mode os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm() == mode {
			return false, nil
		}
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); err != nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return false, err
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}
