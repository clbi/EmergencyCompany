package klientagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// countingSys counts the installations and "installs" by creating
// the file the package is recognised by.
type countingSys struct {
	Simulated
	detect   string
	installs int
}

func (c *countingSys) Install(context.Context, string, []string) error {
	c.installs++
	return os.WriteFile(c.detect, nil, 0o644)
}

// A package that is to be kept updated is reinstalled when the file is replaced,
// but not at every check-in.
func TestPackageUpgrade(t *testing.T) {
	dir := t.TempDir()
	content := []byte("version 1")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(content) }))
	defer ts.Close()
	sum := func() string { h := sha256.Sum256(content); return hex.EncodeToString(h[:]) }
	sys := &countingSys{detect: filepath.Join(dir, "Mattermost.exe")}
	a := &Agent{Dir: dir, Sys: sys, client: ts.Client()}
	pkg := func() klientapi.Package {
		return klientapi.Package{Name: "mattermost-windows-amd64.msi", URL: ts.URL, SHA256: sum(), DetectFile: sys.detect, Upgrade: true}
	}
	ctx := context.Background()

	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{pkg()}})
	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{pkg()}})
	if sys.installs != 1 || !a.packageResults[0].Installed {
		t.Fatalf("installationer %d, %+v", sys.installs, a.packageResults)
	}
	content = []byte("version 2")
	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{pkg()}})
	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{pkg()}})
	if sys.installs != 2 {
		t.Fatalf("updated %d times, expected once", sys.installs-1)
	}
	var saved map[string]string
	b, _ := os.ReadFile(filepath.Join(dir, packagesFile))
	if json.Unmarshal(b, &saved) != nil || saved["mattermost-windows-amd64.msi"] != sum() {
		t.Fatalf("sparat: %s", b)
	}

	// If the program already existed when the agent first saw the package, it is assumed to be
	// that version.
	_ = os.Remove(filepath.Join(dir, packagesFile))
	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{pkg()}})
	if sys.installs != 2 {
		t.Fatal("reinstalled a program that already existed")
	}
	// Packages without Upgrade are only installed when they are missing.
	p := pkg()
	p.Upgrade, p.Name = false, "annat"
	content = []byte("version 3")
	p.SHA256 = sum()
	a.apply(ctx, klientapi.Instructions{Packages: []klientapi.Package{p}})
	if sys.installs != 2 {
		t.Fatal("reinstalled a package without Upgrade")
	}
}

func TestChatUserConfig(t *testing.T) {
	chat := klientapi.Chat{Name: "The Company Ltd", URL: "https://chatt.exempel.se"}
	path := filepath.Join(t.TempDir(), ".config", "Mattermost", "config.json")
	load := func() map[string]any {
		t.Helper()
		var m map[string]any
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &m) != nil {
			t.Fatalf("config.json: %v %s", err, b)
		}
		return m
	}

	// New user: a file with only the server.
	if err := chatUserConfig(path, chat); err != nil {
		t.Fatal(err)
	}
	m := load()
	servers := m["servers"].([]any)
	if m["version"] != 4.0 || len(servers) != 1 || servers[0].(map[string]any)["url"] != chat.URL || m["autoCheckForUpdates"] != false {
		t.Fatalf("new file: %v", m)
	}
	// Again: no duplicate, even with a trailing slash.
	chat2 := chat
	chat2.URL += "/"
	if err := chatUserConfig(path, chat2); err != nil || len(load()["servers"].([]any)) != 1 {
		t.Fatalf("dubblett: %v %v", err, load())
	}

	// The user's own servers and settings are kept.
	_ = os.WriteFile(path, []byte(`{"version":4,"darkMode":true,"servers":[{"name":"Own","url":"https://egen.se","order":0}]}`), 0o600)
	if err := chatUserConfig(path, chat); err != nil {
		t.Fatal(err)
	}
	m = load()
	servers = m["servers"].([]any)
	if m["darkMode"] != true || len(servers) != 2 || servers[1].(map[string]any)["order"] != 1.0 || servers[1].(map[string]any)["name"] != chat.Name {
		t.Fatalf("existing file: %v", m)
	}

	// Another format is not touched.
	old := `{"version":3,"teams":[]}`
	_ = os.WriteFile(path, []byte(old), 0o600)
	if err := chatUserConfig(path, chat); err != nil || read(t, "/", path) != old {
		t.Fatalf("version 3 was changed: %v", err)
	}
}

func TestChatMacAndDMG(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{have: map[string]bool{}}
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "hdiutil" && args[0] == "attach" {
			mnt := args[len(args)-2]
			_ = os.MkdirAll(filepath.Join(mnt, "Mattermost.app", "Contents"), 0o755)
			_ = os.Symlink("/Applications", filepath.Join(mnt, "Applications"))
		}
		return f.run(ctx, name, args...)
	}
	u := &Unix{OS: klientapi.Darwin, Root: root, Run: run, Has: f.has}
	in := testInstructions
	in.Chat = &klientapi.Chat{Name: "Smith & Co", URL: "https://chatt.exempel.se"}
	if errs := u.Configure(context.Background(), in); len(errs) > 0 {
		t.Fatal(errs)
	}
	plist := read(t, root, ChatPrefsMac)
	for _, want := range []string{"<string>Smith &amp; Co</string>", "<string>https://chatt.exempel.se</string>", "<key>EnableAutoUpdater</key>\n\t<false/>"} {
		if !strings.Contains(plist, want) {
			t.Errorf("the settings lack %q:\n%s", want, plist)
		}
	}

	// An old version is replaced.
	_ = os.MkdirAll(filepath.Join(root, "Applications", "Mattermost.app", "gammal"), 0o755)
	if err := u.Install(context.Background(), "/tmp/mattermost-darwin-universal.dmg", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "Applications", "Mattermost.app", "gammal")); !os.IsNotExist(err) {
		t.Error("the old version remains")
	}
	ran := strings.Join(f.ran, "\n")
	for _, want := range []string{"hdiutil attach -nobrowse -readonly", "ditto ", filepath.Join(root, "Applications", "Mattermost.app"), "hdiutil detach"} {
		if !strings.Contains(ran, want) {
			t.Errorf("did not run %q:\n%s", want, ran)
		}
	}

	// Linux gets the server via the sign-in helper, Mac does not.
	if strings.Contains(read(t, root, EnvFile), "chatt.exempel.se") {
		t.Error("Mac got the chat in miljo.json")
	}
	lroot := t.TempDir()
	lf := &fakeCmds{have: map[string]bool{"dnf": true}}
	lu := &Unix{OS: klientapi.Linux, Root: lroot, Run: lf.run, Has: lf.has}
	if lu.packageFormat() != "rpm" {
		t.Error("Fedora should get rpm")
	}
	_ = lu.Configure(context.Background(), in)
	home := t.TempDir()
	if err := (&User{OS: klientapi.Linux, Home: home, Root: lroot, Run: lf.run, Has: lf.has}).Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, home, ".config/Mattermost/config.json"), "https://chatt.exempel.se") {
		t.Error("the chat program on Linux got no server")
	}
	if _, err := os.Stat(filepath.Join(lroot, ChatPrefsMac)); !os.IsNotExist(err) {
		t.Error("Linux got the Mac's settings")
	}
}
