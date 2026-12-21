package clientagent

// The chat program (Mattermost Desktop) on Mac and Linux. Windows is configured
// with registry values from client management.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// ChatPrefsMac is the chat program's managed settings on Mac, which
// the program reads with CFPreferences (the same keys as the Windows GPO).
const ChatPrefsMac = "/Library/Managed Preferences/Mattermost.Desktop.plist"

// packageFormat is deb or rpm: which packages the Linux computer installs.
func (u *Unix) packageFormat() string {
	switch {
	case u.has("apt-get"):
		return "deb"
	case u.has("dnf"):
		return "rpm"
	}
	return ""
}

// installDMG mounts a disk image and copies the program in it to
// /Applications, replacing an earlier version.
func (u *Unix) installDMG(ctx context.Context, file string) error {
	mnt, err := os.MkdirTemp("", "ec-dmg-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(mnt) }()
	if _, err := u.run(ctx, "hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mnt, file); err != nil {
		return err
	}
	defer func() { _, _ = u.run(context.WithoutCancel(ctx), "hdiutil", "detach", mnt, "-force") }()
	apps, _ := filepath.Glob(filepath.Join(mnt, "*.app"))
	if len(apps) != 1 {
		return fmt.Errorf("the disk image has %d programs, expected one", len(apps))
	}
	dst := u.p(filepath.Join("/Applications", filepath.Base(apps[0])))
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	_, err = u.run(ctx, "ditto", apps[0], dst)
	return err
}

// chatMac writes the chat program's settings: the company server
// preset, and no own updates since the agent updates.
func (u *Unix) chatMac(c *clientapi.Chat) error {
	if c == nil {
		return nil
	}
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>DefaultServerList</key>
	<array>
		<dict>
			<key>name</key>
			<string>` + esc(c.Name) + `</string>
			<key>url</key>
			<string>` + esc(c.URL) + `</string>
		</dict>
	</array>
	<key>EnableAutoUpdater</key>
	<false/>
</dict>
</plist>
`
	_, err := u.writeIfChanged(ChatPrefsMac, []byte(plist), 0o644)
	return err
}

// chatUserConfig adds the company server to the chat program's
// settings for a user on Linux, where the program reads no
// policies. The user's own settings and servers are kept.
func chatUserConfig(path string, c clientapi.Chat) error {
	cfg := map[string]any{}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		cfg["version"] = 4
		cfg["autoCheckForUpdates"] = false
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil // the program rewrites a broken file itself
		}
		if v, _ := cfg["version"].(float64); v != 4 {
			return nil // another format, which the program upgrades itself
		}
	}
	servers, _ := cfg["servers"].([]any)
	for _, s := range servers {
		if m, ok := s.(map[string]any); ok {
			if u, _ := m["url"].(string); strings.TrimRight(u, "/") == strings.TrimRight(c.URL, "/") {
				return nil
			}
		}
	}
	cfg["servers"] = append(servers, map[string]any{"name": c.Name, "url": c.URL, "order": len(servers)})
	out, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}
