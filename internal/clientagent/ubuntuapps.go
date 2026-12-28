package clientagent

import (
	"context"
	"errors"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/ubuntuapps"
)

// PackageInstaller installs programs from the system's own sources, as Ubuntu
// does (ADR 0050). Programs that are already installed are updated if the
// system does not do that by itself.
type PackageInstaller interface {
	InstallPackages(ctx context.Context, ids []string) map[string]clientapi.AppResult
}

// aptInstall is apt-get install without questions. Another apt may be running,
// for example Ubuntu's own updates, and is waited for.
func (u *Unix) aptInstall(ctx context.Context, packages ...string) ([]byte, error) {
	return u.run(ctx, "apt-get", append([]string{"install", "-y", "-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold"}, packages...)...)
}

// InstallPackages implements PackageInstaller.
func (u *Unix) InstallPackages(ctx context.Context, ids []string) map[string]clientapi.AppResult {
	out := map[string]clientapi.AppResult{}
	aptReady := false
	for _, id := range ids {
		var err error
		// The ids come from client management, which checks them too.
		if source, name := ubuntuapps.Split(id); !ubuntuapps.ValidID(id) {
			err = errors.New("invalid id")
		} else if source == ubuntuapps.Snap {
			err = u.installSnap(ctx, name)
		} else {
			if !aptReady {
				// The computer may have been turned off in the middle of the
				// last installation, and a new one has no package lists.
				_, _ = u.run(ctx, "dpkg", "--force-confold", "--configure", "-a")
				_, _ = u.run(ctx, "apt-get", "update")
				aptReady = true
			}
			var text []byte
			if text, err = u.aptInstall(ctx, name); err != nil {
				err = errors.New(installError(string(text), err))
			}
		}
		r := clientapi.AppResult{ID: id, Installed: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		out[id] = r
	}
	return out
}

// installSnap installs a snap for all users. snapd updates it after that.
func (u *Unix) installSnap(ctx context.Context, name string) error {
	if !u.has("snap") {
		return errors.New("snap is not on the computer")
	}
	// On a new computer snapd is still setting itself up.
	if _, err := u.run(ctx, "snap", "wait", "system", "seed.loaded"); err != nil {
		return err
	}
	text, err := u.run(ctx, "snap", "install", name)
	if err != nil && strings.Contains(string(text), "--classic") {
		// The program is not confined, like one from apt. snap wants to hear that
		// this is known.
		text, err = u.run(ctx, "snap", "install", "--classic", name)
	}
	if err != nil {
		return errors.New(installError(string(text), err))
	}
	return nil
}

// installError is what apt or snap says went wrong, without the rest of the
// output. The lines with the cause start with E: or error:.
func installError(text string, err error) string {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "E: ") || strings.HasPrefix(l, "error: ") {
			lines = append(lines, l[strings.Index(l, " ")+1:])
		}
	}
	msg := strings.Join(lines, " ")
	if msg == "" {
		msg = err.Error()
	}
	if len(msg) > 500 {
		msg = strings.ToValidUTF8(msg[len(msg)-500:], "")
	}
	return msg
}
