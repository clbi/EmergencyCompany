package clientagent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestShortcuts(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{}
	u := &Unix{OS: clientapi.Darwin, Root: root, Run: f.run, Has: f.has}
	in := clientapi.Instructions{Shortcuts: []clientapi.Link{{Name: "Chat", URL: "https://chatt.exempel.se/?a=1&b=2"}}}
	if errs := u.Configure(context.Background(), in); len(errs) > 0 {
		t.Fatal(errs)
	}
	if s := read(t, root, "/Applications/Chat.webloc"); !strings.Contains(s, "<string>https://chatt.exempel.se/?a=1&amp;b=2</string>") {
		t.Errorf("Mac: %s", s)
	}

	desktop, menu := filepath.Join(root, "Desktop"), filepath.Join(root, "Programs")
	if err := writeShortcuts([]string{desktop, menu}, ".url", urlFile, []clientapi.Link{{Name: `Chat\..`, URL: "https://chatt.exempel.se\r\nIconFile=x"}}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{desktop, menu} {
		if s := read(t, dir, "Chat_...url"); s != "[InternetShortcut]\r\nURL=https://chatt.exempel.seIconFile=x\r\n" {
			t.Errorf("Windows: %q", s)
		}
	}
}
