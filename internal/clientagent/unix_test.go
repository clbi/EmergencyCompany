package clientagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

type fakeCmds struct {
	have map[string]bool
	ran  []string
	fail map[string]bool
}

func (f *fakeCmds) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.ran = append(f.ran, line)
	for p, on := range f.fail {
		if on && strings.Contains(line, p) {
			return nil, os.ErrPermission
		}
	}
	return nil, nil
}

func (f *fakeCmds) has(name string) bool { return f.have[name] }

var testInstructions = clientapi.Instructions{
	CA:      "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
	Updates: &clientapi.UpdatePolicy{Automatic: true, Hour: 3},
	Wifi:    &clientapi.Wifi{SSID: "Företaget", ServerName: "radius.exempel.se"},
	Shares:  []clientapi.Share{{Name: "Gemensam", URL: "smb://files.exempel.se/gemensam"}, {Name: "Hem", URL: "smb://files.exempel.se/hem"}},
	Links:   []clientapi.Link{{Name: "Inloggning", URL: "https://id.exempel.se"}},
}

func read(t *testing.T, root, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLinuxConfigure(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{have: map[string]bool{"update-ca-certificates": true, "apt-get": true, "unattended-upgrade": true, "nmcli": true}}
	u := &Unix{OS: clientapi.Linux, Root: root, Run: f.run, Has: f.has}
	if errs := u.Configure(context.Background(), testInstructions); len(errs) > 0 {
		t.Fatal(errs)
	}
	if !strings.Contains(read(t, root, "/usr/local/share/ca-certificates/ec-foretags-ca.crt"), "BEGIN CERTIFICATE") {
		t.Error("the CA is missing")
	}
	if !strings.Contains(read(t, root, "/etc/apt/apt.conf.d/52ec-uppdateringar"), `Unattended-Upgrade "1"`) ||
		!strings.Contains(read(t, root, "/etc/systemd/system/apt-daily-upgrade.timer.d/ec-klient.conf"), "*-*-* 03:00") {
		t.Error("uppdateringar")
	}
	nm := read(t, root, "/etc/NetworkManager/system-connections/ec-F_retaget.nmconnection")
	for _, want := range []string{"ssid=Företaget", "eap=ttls;", "phase2-auth=pap", "domain-suffix-match=radius.exempel.se", "ca-cert=" + PublicCA, "password-flags=1"} {
		if !strings.Contains(nm, want) {
			t.Errorf("NetworkManager lacks %q", want)
		}
	}
	if st, _ := os.Stat(filepath.Join(root, "/etc/NetworkManager/system-connections/ec-F_retaget.nmconnection")); st.Mode().Perm() != 0o600 {
		t.Errorf("the NetworkManager file has mode %v", st.Mode())
	}
	if ff := read(t, root, "/etc/firefox/policies/policies.json"); !strings.Contains(ff, `"ImportEnterpriseRoots": true`) || !strings.Contains(ff, "https://id.exempel.se") {
		t.Errorf("Firefox: %s", ff)
	}
	if !strings.Contains(read(t, root, "/etc/opt/chrome/policies/managed/emergencycompany.json"), "https://id.exempel.se") {
		t.Error("Chrome bookmarks")
	}
	if !strings.Contains(read(t, root, "/etc/xdg/autostart/ec-klient-anvandare.desktop"), BinPath+" user") {
		t.Error("autostart")
	}
	want := []string{"update-ca-certificates", "systemctl daemon-reload", "nmcli connection reload"}
	if strings.Join(f.ran, "|") != strings.Join(want, "|") {
		t.Errorf("ran %q, expected %q", f.ran, want)
	}
	// Nothing has changed, so nothing runs again.
	f.ran = nil
	if errs := u.Configure(context.Background(), testInstructions); len(errs) > 0 || len(f.ran) > 0 {
		t.Errorf("second time: %v %q", errs, f.ran)
	}

	// The sign-in helper adds bookmarks once and the CA to NSS.
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".config", "gtk-3.0"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".config", "gtk-3.0", "bookmarks"), []byte("file:///home/a/Dokument\nsmb://filer.exempel.se/gemensam Gemensam"), 0o644)
	hf := &fakeCmds{have: map[string]bool{"certutil": true}, fail: map[string]bool{" -L ": true}}
	h := &User{OS: clientapi.Linux, Home: home, Root: root, Run: hf.run, Has: hf.has}
	for i := 0; i < 2; i++ {
		if err := h.Apply(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	bm := read(t, home, ".config/gtk-3.0/bookmarks")
	if bm != "file:///home/a/Dokument\nsmb://files.exempel.se/gemensam Gemensam\nsmb://files.exempel.se/hem Hem\n" {
		t.Errorf("bookmarks: %q", bm)
	}
	// The pretend NSS database forgets, so the CA is added both times.
	if len(hf.ran) != 4 || !strings.Contains(hf.ran[0], " -L ") || !strings.Contains(hf.ran[1], " -A ") {
		t.Errorf("certutil: %q", hf.ran)
	}
}

func TestLinuxConfigureWithoutTools(t *testing.T) {
	f := &fakeCmds{have: map[string]bool{}}
	u := &Unix{OS: clientapi.Linux, Root: t.TempDir(), Run: f.run, Has: f.has}
	errs := u.Configure(context.Background(), testInstructions)
	if len(errs) != 3 {
		t.Fatalf("expected errors for CA, updates and Wi-Fi: %v", errs)
	}
}

func TestMacConfigure(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{have: map[string]bool{}}
	u := &Unix{OS: clientapi.Darwin, Root: root, Run: f.run, Has: f.has}
	if errs := u.Configure(context.Background(), testInstructions); len(errs) > 0 {
		t.Fatal(errs)
	}
	ran := strings.Join(f.ran, "\n")
	for _, want := range []string{"security verify-cert -c", "AutomaticallyInstallMacOSUpdates -bool true", "com.apple.commerce AutoUpdate -bool true"} {
		if !strings.Contains(ran, want) {
			t.Errorf("did not run %q:\n%s", want, ran)
		}
	}
	if strings.Contains(ran, "nmcli") {
		t.Error("Mac fick NetworkManager")
	}
	if !strings.Contains(read(t, root, "/Library/LaunchAgents/se.emergencycompany.ec-klient-anvandare.plist"), "anvandare") {
		t.Error("LaunchAgent")
	}
	// macOS does not trust the CA: the error says what the user should do.
	f.fail = map[string]bool{"security verify-cert": true}
	errs := u.Configure(context.Background(), testInstructions)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "the profile") {
		t.Errorf("error: %v", errs)
	}
	home := t.TempDir()
	if err := (&User{OS: clientapi.Darwin, Home: home, Root: root}).Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, home, "File server/Gemensam.inetloc"), "smb://files.exempel.se/gemensam") {
		t.Error("shortcut to the share")
	}
}

func TestLinuxUpdatesEverything(t *testing.T) {
	root := t.TempDir()
	f := &fakeCmds{have: map[string]bool{"apt-get": true, "unattended-upgrade": true, "flatpak": true}}
	u := &Unix{OS: clientapi.Linux, Root: root, Run: f.run, Has: f.has}
	if err := u.updates(context.Background(), clientapi.UpdatePolicy{Automatic: true, Hour: 2}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, root, "/etc/apt/apt.conf.d/52ec-uppdateringar"), `Origins-Pattern { "origin=*"; }`) {
		t.Error("the third-party repositories are not updated")
	}
	tm := read(t, root, "/etc/systemd/system/ec-flatpak-uppdatering.timer")
	if !strings.Contains(tm, "OnCalendar=*-*-* 02:00") || !strings.Contains(tm, "WantedBy=timers.target") || strings.Contains(tm, "OnCalendar=\n") {
		t.Errorf("Flatpak-timern:\n%s", tm)
	}
	if !strings.Contains(read(t, root, "/etc/systemd/system/ec-flatpak-uppdatering.service"), "flatpak update --system --noninteractive -y") {
		t.Error("the Flatpak service")
	}
	if got := strings.Join(f.ran, "\n"); !strings.Contains(got, "systemctl enable --now ec-flatpak-uppdatering.timer") {
		t.Errorf("the timer was not enabled:\n%s", got)
	}
}

func TestLinuxRebootRequired(t *testing.T) {
	root := t.TempDir()
	u := &Unix{OS: clientapi.Linux, Root: root, Has: func(string) bool { return false }}
	if u.RebootRequired(context.Background()) {
		t.Fatal("restart without /run/reboot-required")
	}
	_ = os.MkdirAll(filepath.Join(root, "run"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "run/reboot-required"), nil, 0o644)
	if !u.RebootRequired(context.Background()) {
		t.Fatal("/run/reboot-required is not seen")
	}
}
