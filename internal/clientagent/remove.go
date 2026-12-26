package clientagent

// Programs that should not be on the computer (ADR 0042), and shortcuts to web
// services. The parts that only exist on Windows are in system_windows.go.

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Remover removes programs that are installed for all users.
type Remover interface {
	// Remove removes the program if it is on the computer, and says whether it
	// was.
	Remove(ctx context.Context, r clientapi.Removal) (bool, error)
}

// productCode is what Windows Installer calls a program, which msiexec /x takes.
var productCode = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)

// removePrograms removes what client management does not want on the computer. It
// looks at every check-in, so a failed removal is tried again and a program that
// comes back is removed again.
func (a *Agent) removePrograms(ctx context.Context, list []clientapi.Removal) {
	a.removalResults = nil
	rm, ok := a.Sys.(Remover)
	if !ok {
		return
	}
	for _, r := range list {
		res := clientapi.RemovalResult{Name: r.Name}
		if removed, err := rm.Remove(ctx, r); err != nil {
			res.Error = err.Error()
			a.fail("removing %s: %v", r.Name, err)
		} else {
			res.Gone = true
			if removed {
				a.log().Info("program removed", "program", r.Name)
			}
		}
		a.removalResults = append(a.removalResults, res)
	}
}

var (
	macApp       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*\.app$`)
	linuxPackage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
)

// Remove implements Remover.
func (u *Unix) Remove(ctx context.Context, r clientapi.Removal) (bool, error) {
	if u.OS == clientapi.Darwin {
		return u.removeMacApp(ctx, r.MacApp)
	}
	return u.removeLinuxPackage(ctx, r.LinuxPackage)
}

// removeMacApp quits a program and deletes it from /Applications.
func (u *Unix) removeMacApp(ctx context.Context, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	if !macApp.MatchString(name) {
		return false, fmt.Errorf("invalid program name %q", name)
	}
	path := "/Applications/" + name
	if _, err := os.Lstat(u.p(path)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// pkill fails when the program is not running.
	_, _ = u.run(ctx, "pkill", "-TERM", "-f", "^"+regexp.QuoteMeta(path)+"/")
	return true, os.RemoveAll(u.p(path))
}

// removeLinuxPackage removes a package with dpkg or rpm. Unlike apt-get and dnf
// they refuse when another package needs it, instead of removing that one too.
func (u *Unix) removeLinuxPackage(ctx context.Context, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	if !linuxPackage.MatchString(name) {
		return false, fmt.Errorf("invalid package name %q", name)
	}
	switch u.packageFormat() {
	case "deb":
		out, err := u.run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Status}", name)
		if err != nil {
			if strings.Contains(string(out), "no packages found") {
				return false, nil
			}
			return false, err
		}
		// A removed package can still be known, as config-files.
		if s := strings.TrimSpace(string(out)); s == "config-files" || s == "not-installed" {
			return false, nil
		}
		_, err = u.run(ctx, "dpkg", "--remove", name)
		return err == nil, err
	case "rpm":
		if out, err := u.run(ctx, "rpm", "-q", name); err != nil {
			if strings.Contains(string(out), "is not installed") {
				return false, nil
			}
			return false, err
		}
		_, err := u.run(ctx, "rpm", "-e", name)
		return err == nil, err
	}
	return false, errors.New("neither apt-get nor dnf exists")
}

// writeShortcuts puts a file per web service in each of the directories.
func writeShortcuts(dirs []string, ext string, content func(url string) string, links []clientapi.Link) error {
	var errs []error
	for _, l := range links {
		for _, dir := range dirs {
			_, err := writeFileIfChanged(filepath.Join(dir, unsafeFile(l.Name)+ext), []byte(content(l.URL)), 0o644)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// urlFile is a shortcut for Windows (.url).
func urlFile(url string) string {
	return "[InternetShortcut]\r\nURL=" + strings.NewReplacer("\r", "", "\n", "").Replace(url) + "\r\n"
}

// weblocFile is a shortcut for Mac (.webloc).
func weblocFile(url string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(url))
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>URL</key>
	<string>` + b.String() + `</string>
</dict>
</plist>
`
}
