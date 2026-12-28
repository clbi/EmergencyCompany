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

func TestDirectorySignIn(t *testing.T) {
	root := t.TempDir()
	write := func(path, text string) {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755)
		if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(gdmSettings+"/00-upstream-settings", "")
	d := &clientapi.Directory{URL: "ldaps://ldap.exempel.se", BaseDN: "dc=exempel,dc=se", BindDN: "cn=computers,ou=services,dc=exempel,dc=se",
		BindPassword: "secret", CA: "CA\n", AdminGroup: "admins"}
	f := &fakeCmds{have: map[string]bool{"apt-get": true}}
	u := &Unix{OS: clientapi.Linux, Root: root, Run: f.run, Has: f.has}
	if err := u.directory(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	ran := strings.Join(f.ran, "\n")
	for _, want := range []string{"sssd-ldap libnss-sss libpam-sss", "systemctl restart sssd.service", "--enable sss mkhomedir", "generate-config"} {
		if !strings.Contains(ran, want) {
			t.Errorf("%q did not run:\n%s", want, ran)
		}
	}
	conf := read(t, root, sssdConf)
	for _, want := range []string{"ldap_uri = ldaps://ldap.exempel.se\n", "ldap_default_authtok = secret\n", "ldap_tls_reqcert = demand\n", "ldap_tls_cacert = " + DirectoryCA + "\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("sssd.conf lacks %q", want)
		}
	}
	for path, mode := range map[string]os.FileMode{sssdConf: 0o600, "/etc/sudoers.d/61-ec-directory": 0o440} {
		if st, err := os.Stat(filepath.Join(root, path)); err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, st, err)
		}
	}
	if s := read(t, root, "/etc/sudoers.d/61-ec-directory"); !strings.Contains(s, "\n%admins ALL=(ALL:ALL) ALL\n") {
		t.Errorf("sudoers: %s", s)
	}

	// Nothing has changed, so only the check that SSSD is running is made.
	write("/usr/share/pam-configs/sss", "")
	write("/etc/pam.d/common-auth", "auth pam_sss.so")
	write("/etc/pam.d/common-session", "session pam_mkhomedir.so")
	f.have["sssd"], f.ran = true, nil
	if err := u.directory(context.Background(), d); err != nil || !slices.Equal(f.ran, []string{"systemctl is-active --quiet sssd.service"}) {
		t.Errorf("second time: %v %q", err, f.ran)
	}
	// SSSD that is not running is started again.
	f.fail, f.ran = map[string]bool{"is-active": true}, nil
	if err := u.directory(context.Background(), d); err != nil || !slices.Contains(f.ran, "systemctl restart sssd.service") {
		t.Errorf("stopped: %v %q", err, f.ran)
	}
}

func TestInstallPackages(t *testing.T) {
	var ran []string
	u := &Unix{OS: clientapi.Linux, Has: func(string) bool { return true }, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		ran = append(ran, line)
		switch {
		case line == "snap install code":
			return []byte("error: This revision of snap \"code\" was published using classic confinement\n       repeat the command including --classic."), errors.New("exit status 1")
		case strings.HasSuffix(line, " missing"):
			return []byte("Reading package lists...\nE: Unable to locate package missing\n"), errors.New("exit status 100")
		}
		return nil, nil
	}}
	got := u.InstallPackages(context.Background(), []string{"apt:vlc", "apt:missing", "snap:spotify", "snap:code", "apt:vlc-"})
	want := map[string]clientapi.AppResult{
		"apt:vlc":      {ID: "apt:vlc", Installed: true},
		"apt:missing":  {ID: "apt:missing", Error: "Unable to locate package missing"},
		"snap:spotify": {ID: "snap:spotify", Installed: true},
		"snap:code":    {ID: "snap:code", Installed: true},
		"apt:vlc-":     {ID: "apt:vlc-", Error: "invalid id"},
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: %+v", id, got[id])
		}
	}
	if !slices.Contains(ran, "snap install --classic code") || slices.Contains(ran, "snap install --classic spotify") {
		t.Errorf("ran %q", ran)
	}
	if n := len(slices.DeleteFunc(ran, func(s string) bool { return s != "apt-get update" })); n != 1 {
		t.Errorf("fetched the package lists %d times", n)
	}

	// The programs go through the same rounds as winget's.
	a := &Agent{Dir: t.TempDir(), Sys: u}
	a.applyApps(context.Background(), &clientapi.Apps{IDs: []string{"apt:vlc", "apt:missing"}})
	a.appsWG.Wait()
	if r := a.appResults(); len(r) != 2 || r[0].Installed || !r[1].Installed {
		t.Errorf("%+v", r)
	}
}
