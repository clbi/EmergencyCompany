package ubuntuautoinstall

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

const testCA = "-----BEGIN CERTIFICATE-----\nMTIz\n-----END CERTIFICATE-----\n"

func options() Options {
	return Options{ComputerName: "PC-0001", AdminPassword: "Hemligt-1", ClientsURL: "https://clients.exempel.se", CompanyCA: testCA}
}

func TestGenerate(t *testing.T) {
	b, err := Generate(options())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "#cloud-config\n") || strings.Contains(string(b), "Hemligt-1") {
		t.Fatalf("no cloud-config header, or the password in plain text:\n%s", b)
	}
	var doc struct {
		Autoinstall struct {
			Version  int
			Identity struct{ Hostname, Username, Password string }
			Late     []string `yaml:"late-commands"`
		}
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	a := doc.Autoinstall
	if a.Version != 1 || a.Identity.Hostname != "PC-0001" || a.Identity.Username != AdminUser ||
		bcrypt.CompareHashAndPassword([]byte(a.Identity.Password), []byte("Hemligt-1")) != nil {
		t.Fatalf("%+v", a)
	}

	// The late-commands write the files that connect the computer.
	root := t.TempDir()
	for _, c := range a.Late {
		if strings.HasPrefix(c, "curtin") {
			continue
		}
		if out, err := exec.Command("sh", "-c", strings.ReplaceAll(c, "/target/", root+"/")).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc/ec-connect/ca.crt")); string(got) != testCA {
		t.Errorf("ca.crt: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc/systemd/system/ec-connect.service")); string(got) != connectUnit {
		t.Errorf("ec-connect.service:\n%s", got)
	}
	script := filepath.Join(root, "usr/local/sbin/ec-connect")
	st, err := os.Stat(script)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("ec-connect: %v %v", st, err)
	}
	if out, err := exec.Command("sh", "-n", script).CombinedOutput(); err != nil {
		t.Errorf("ec-connect: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(script); !strings.Contains(string(got), "'https://clients.exempel.se/install.sh'") {
		t.Errorf("ec-connect:\n%s", got)
	}
}

func TestInvalidOptions(t *testing.T) {
	for name, change := range map[string]func(*Options){
		"computer name": func(o *Options) { o.ComputerName = "pc 1" },
		"password":      func(o *Options) { o.AdminPassword = "" },
		"http":          func(o *Options) { o.ClientsURL = "http://clients.exempel.se" },
		"quote":         func(o *Options) { o.ClientsURL = "https://clients.exempel.se/'; reboot" },
		"CA":            func(o *Options) { o.CompanyCA = "" },
	} {
		o := options()
		change(&o)
		if _, err := Generate(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
