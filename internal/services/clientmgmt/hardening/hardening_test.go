package hardening

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestFor(t *testing.T) {
	for _, p := range []string{clientapi.Windows, clientapi.Linux, clientapi.Darwin} {
		h := For(p)
		if h == nil || h.Script == "" || len(h.SHA256) != 64 {
			t.Fatalf("%s: %+v", p, h)
		}
	}
	if For("plan9") != nil {
		t.Fatal("unknown platform got a script")
	}
}

func TestShellScriptsParse(t *testing.T) {
	for _, f := range []string{"linux.sh", "macos.sh"} {
		if out, err := exec.Command("sh", "-n", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", f, err, out)
		}
	}
}

// The Linux clients should have the same kernel settings and auditing as
// the conductor and hosts in the USB image (ADR 0016), except what only applies to
// servers.
func TestLinuxMatchesImage(t *testing.T) {
	script, err := os.ReadFile("linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(script)
	settings := regexp.MustCompile(`(?m)^([a-z0-9_.]+) = (\S+)$`)
	b, err := os.ReadFile("../../../../image/mkosi.extra/etc/sysctl.d/60-ec-harda.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range settings.FindAllStringSubmatch(string(b), -1) {
		if m[1] == "kernel.sysrq" || strings.HasPrefix(m[1], "fs.protected_fifos") || strings.HasPrefix(m[1], "fs.protected_regular") {
			continue // only on servers
		}
		if !strings.Contains(s, m[0]+"\n") {
			t.Errorf("linux.sh lacks %q from the image", m[0])
		}
	}
	b, err = os.ReadFile("../../../../image/mkosi.extra/etc/modprobe.d/60-ec-harda.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "install ") && !strings.Contains(s, l+"\n") {
			t.Errorf("linux.sh lacks %q from the image", l)
		}
	}
}

// The Windows script should not depend on the language: groups are given with SID and
// audit categories with GUID.
func TestWindowsLanguageIndependent(t *testing.T) {
	b, err := os.ReadFile("windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, bad := range []string{`\bAdministrators\b`, `\bGuests\b`, `/subcategory:"[A-Z]`} {
		if regexp.MustCompile(bad).MatchString(s) {
			t.Errorf("windows.ps1 contains %s, which depends on the language", bad)
		}
	}
	if !strings.Contains(s, "SeDebugPrivilege = *S-1-5-32-544") {
		t.Error("the user rights are missing")
	}
}
