package harda

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

func TestFor(t *testing.T) {
	for _, p := range []string{klientapi.Windows, klientapi.Linux, klientapi.Darwin} {
		h := For(p)
		if h == nil || h.Script == "" || len(h.SHA256) != 64 {
			t.Fatalf("%s: %+v", p, h)
		}
	}
	if For("plan9") != nil {
		t.Fatal("okänd plattform fick ett skript")
	}
}

func TestShellScriptsParse(t *testing.T) {
	for _, f := range []string{"linux.sh", "macos.sh"} {
		if out, err := exec.Command("sh", "-n", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", f, err, out)
		}
	}
}

// Linux-klienterna ska ha samma kärninställningar och granskning som
// dirigent och värdar i USB-imagen (ADR 0016), utom det som bara gäller
// servrar.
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
			continue // bara på servrar
		}
		if !strings.Contains(s, m[0]+"\n") {
			t.Errorf("linux.sh saknar %q från imagen", m[0])
		}
	}
	b, err = os.ReadFile("../../../../image/mkosi.extra/etc/modprobe.d/60-ec-harda.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "install ") && !strings.Contains(s, l+"\n") {
			t.Errorf("linux.sh saknar %q från imagen", l)
		}
	}
}

// Windows-skriptet ska inte bero på språket: grupper anges med SID och
// granskningskategorier med GUID.
func TestWindowsLanguageIndependent(t *testing.T) {
	b, err := os.ReadFile("windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, bad := range []string{`\bAdministrators\b`, `\bGuests\b`, `/subcategory:"[A-Z]`} {
		if regexp.MustCompile(bad).MatchString(s) {
			t.Errorf("windows.ps1 innehåller %s, som beror på språket", bad)
		}
	}
	if !strings.Contains(s, "SeDebugPrivilege = *S-1-5-32-544") {
		t.Error("användarrättigheterna saknas")
	}
}
