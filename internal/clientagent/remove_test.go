package clientagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

var chatProgram = clientapi.Removal{Name: "Chat program", MSI: "Mattermost", MacApp: "Mattermost.app", LinuxPackage: "mattermost-desktop"}

// The agent reports programs as gone, and tries again after a failure.
func TestRemovePrograms(t *testing.T) {
	ctx := context.Background()
	for platform, name := range map[string]string{"": chatProgram.MSI, clientapi.Darwin: chatProgram.MacApp, clientapi.Linux: chatProgram.LinuxPackage} {
		dir := t.TempDir()
		sim := &Simulated{Dir: dir, Platform: platform}
		if err := sim.save(simState{Installed: []string{name, name + " 2"}}); err != nil {
			t.Fatal(err)
		}
		a := &Agent{Dir: dir, Sys: sim}
		in := clientapi.Instructions{Remove: []clientapi.Removal{chatProgram}}
		for range 2 {
			a.apply(ctx, in)
			if got := sim.state().Installed; !slices.Equal(got, []string{name + " 2"}) {
				t.Errorf("%q: left %v", platform, got)
			}
			if !slices.Equal(a.removalResults, []clientapi.RemovalResult{{Name: chatProgram.Name, Gone: true}}) {
				t.Errorf("%q: %+v", platform, a.removalResults)
			}
		}
		a.apply(ctx, clientapi.Instructions{})
		if a.removalResults != nil {
			t.Errorf("%q: still reported: %+v", platform, a.removalResults)
		}
	}

	f := &fakeCmds{have: map[string]bool{"apt-get": true}, fail: map[string]bool{"dpkg --remove": true}}
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := f.run(ctx, name, args...)
		if name == "dpkg-query" {
			out = []byte("installed")
		}
		return out, err
	}
	a := &Agent{Dir: t.TempDir(), Sys: &Unix{OS: clientapi.Linux, Root: t.TempDir(), Run: run, Has: f.has}}
	a.removePrograms(ctx, []clientapi.Removal{chatProgram})
	if r := a.removalResults[0]; r.Gone || r.Error == "" || len(a.errors) != 1 {
		t.Errorf("a failure: %+v %v", r, a.errors)
	}
	f.fail = nil
	a.removePrograms(ctx, []clientapi.Removal{chatProgram})
	if r := a.removalResults[0]; !r.Gone || r.Error != "" {
		t.Errorf("the next try: %+v", r)
	}
}

func TestRemoveMacApp(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{fail: map[string]bool{"pkill": true}} // it is not running
	u := &Unix{OS: clientapi.Darwin, Root: root, Run: f.run, Has: f.has}
	for _, app := range []string{"Mattermost.app", "Mattermost Beta.app"} {
		_ = os.MkdirAll(filepath.Join(root, "Applications", app, "Contents"), 0o755)
	}
	ctx := context.Background()
	for _, want := range []bool{true, false} {
		if removed, err := u.Remove(ctx, chatProgram); err != nil || removed != want {
			t.Errorf("removed %v %v, expected %v", removed, err, want)
		}
	}
	left, _ := os.ReadDir(filepath.Join(root, "Applications"))
	if len(left) != 1 || left[0].Name() != "Mattermost Beta.app" {
		t.Errorf("left: %v", left)
	}
	if !slices.Equal(f.ran, []string{`pkill -TERM -f ^/Applications/Mattermost\.app/`}) {
		t.Errorf("ran %v", f.ran)
	}
	for _, bad := range []string{"..", "../x.app", "/etc.app", "Utilities", "a/b.app", ".app"} {
		if _, err := u.Remove(ctx, clientapi.Removal{MacApp: bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRemoveLinuxPackage(t *testing.T) {
	ctx := context.Background()
	failed := errors.New("exit status 1")
	for name, c := range map[string]struct {
		tool, query string
		err         error
		removed, ok bool
		last        string
	}{
		"deb installed":       {"apt-get", "installed", nil, true, true, "dpkg --remove mattermost-desktop"},
		"deb removed earlier": {"apt-get", "config-files", nil, false, true, ""},
		"deb never there":     {"apt-get", "dpkg-query: no packages found matching mattermost-desktop", failed, false, true, ""},
		"deb query fails":     {"apt-get", "dpkg-query: error: cannot read", failed, false, false, ""},
		"rpm installed":       {"dnf", "mattermost-desktop-6.4.3-1.x86_64", nil, true, true, "rpm -e mattermost-desktop"},
		"rpm never there":     {"dnf", "package mattermost-desktop is not installed", failed, false, true, ""},
		"rpm query fails":     {"dnf", "error: rpmdb is broken", failed, false, false, ""},
	} {
		f := &fakeCmds{have: map[string]bool{c.tool: true}}
		u := &Unix{OS: clientapi.Linux, Root: t.TempDir(), Has: f.has, Run: func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
			_, _ = f.run(ctx, cmd, args...)
			if len(f.ran) == 1 {
				return []byte(c.query), c.err
			}
			return nil, nil
		}}
		removed, err := u.Remove(ctx, chatProgram)
		if removed != c.removed || (err == nil) != c.ok {
			t.Errorf("%s: %v %v", name, removed, err)
		}
		if last := f.ran[len(f.ran)-1]; (c.last != "" && last != c.last) || (c.last == "" && len(f.ran) != 1) {
			t.Errorf("%s: ran %v", name, f.ran)
		}
	}
	u := &Unix{OS: clientapi.Linux, Root: t.TempDir(), Run: func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, Has: func(string) bool { return true }}
	for _, bad := range []string{"--force-all", "a b", "x;y", "*"} {
		if _, err := u.Remove(ctx, clientapi.Removal{LinuxPackage: bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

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
