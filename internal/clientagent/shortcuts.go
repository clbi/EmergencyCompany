package clientagent

// Shortcuts to web services (ADR 0042).

import (
	"encoding/xml"
	"errors"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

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
