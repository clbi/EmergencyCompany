package klientagent

// Chattprogrammet (Mattermost Desktop) på Mac och Linux. Windows ställs in
// med registervärden från klienthanteringen.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// ChatPrefsMac är chattprogrammets hanterade inställningar på Mac, som
// programmet läser med CFPreferences (samma nycklar som Windows GPO).
const ChatPrefsMac = "/Library/Managed Preferences/Mattermost.Desktop.plist"

// packageFormat är deb eller rpm: vilka paket Linux-datorn installerar.
func (u *Unix) packageFormat() string {
	switch {
	case u.has("apt-get"):
		return "deb"
	case u.has("dnf"):
		return "rpm"
	}
	return ""
}

// installDMG monterar en skivavbild och kopierar programmet i den till
// /Applications, i stället för en tidigare version.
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
		return fmt.Errorf("skivavbilden har %d program, väntade ett", len(apps))
	}
	dst := u.p(filepath.Join("/Applications", filepath.Base(apps[0])))
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	_, err = u.run(ctx, "ditto", apps[0], dst)
	return err
}

// chatMac skriver chattprogrammets inställningar: företagets server
// förinställd, och ingen egen uppdatering eftersom agenten uppdaterar.
func (u *Unix) chatMac(c *klientapi.Chat) error {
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

// chatUserConfig lägger till företagets server i chattprogrammets
// inställningar för en användare på Linux, där programmet inte läser några
// policyer. Användarens egna inställningar och servrar behålls.
func chatUserConfig(path string, c klientapi.Chat) error {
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
			return nil // programmet skriver om en trasig fil själv
		}
		if v, _ := cfg["version"].(float64); v != 4 {
			return nil // ett annat format, som programmet uppgraderar själv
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
