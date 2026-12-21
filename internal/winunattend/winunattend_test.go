package winunattend

import (
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
)

func base() Options {
	return Options{ComputerName: "PC-0001", Organization: "Exempel & Co", AdminPassword: "Hemligt<1>",
		Join: SambaAD, Domain: "ad.exempel.se", JoinUser: "ec-join", JoinPassword: "Join-123",
		SetupURL: "http://10.20.0.16/klient/setup.ps1", SetupSHA256: strings.Repeat("ab", 32), SetupArgs: "-Token abc123"}
}

func TestSambaAD(t *testing.T) {
	b, err := Generate(base())
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := xml.Unmarshal(b, &v); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, b)
	}
	s := string(b)
	for _, want := range []string{
		"<ComputerName>PC-0001</ComputerName>", "<JoinDomain>ad.exempel.se</JoinDomain>",
		"Exempel &amp; Co", encodePassword("Hemligt<1>", "AdministratorPassword"), "HideOnlineAccountScreens", GenericProKey,
		"<Value>Windows 11 Pro</Value>", strings.Repeat("AB", 32), "-Token abc123",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestEntra(t *testing.T) {
	o := base()
	o.Join, o.Domain, o.JoinUser, o.JoinPassword = Entra, "", "", ""
	b, err := Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "UnattendedJoin") || strings.Contains(s, "HideOnlineAccountScreens") {
		t.Fatal("Entra should let the user sign in with the work account in OOBE")
	}
}

func TestInvalid(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"long name":     func(o *Options) { o.ComputerName = "MUCH-TOO-LONG-A-NAME" },
		"no domain":     func(o *Options) { o.Domain = "" },
		"no checksum":   func(o *Options) { o.SetupSHA256 = "" },
		"farlig args":   func(o *Options) { o.SetupArgs = "-Token x; Remove-Item C:" },
		"risky address": func(o *Options) { o.SetupURL = "http://x/$(evil)" },
		"unknown join":  func(o *Options) { o.Join = "nis" },
	} {
		o := base()
		mod(&o)
		if _, err := Generate(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEvaluation(t *testing.T) {
	o := base()
	o.Evaluation, o.UILanguage = true, "en-GB"
	b, err := Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := xml.Unmarshal(b, &v); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, b)
	}
	s := string(b)
	if !regexp.MustCompile(`<Key>/IMAGE/INDEX</Key>\s*<Value>1</Value>`).MatchString(s) {
		t.Error("image 1 missing")
	}
	for _, bad := range []string{"<ProductKey>", GenericProKey, "/IMAGE/NAME"} {
		if strings.Contains(s, bad) {
			t.Errorf("has %q", bad)
		}
	}
	if !strings.Contains(s, "<UILanguage>en-GB</UILanguage>") || !strings.Contains(s, "<UserLocale>sv-SE</UserLocale>") {
		t.Error("wrong language")
	}
}

// Windows Setup rejects the whole answer file if a command in specialize is
// longer than 259 characters.
func TestCommandLength(t *testing.T) {
	o := base()
	o.SetupURL = "http://klient." + strings.Repeat("long-", 30) + "exempel.se/setup.ps1"
	b, err := Generate(o)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Settings []struct {
			Component []struct {
				Commands []string `xml:"RunSynchronous>RunSynchronousCommand>Path"`
			} `xml:"component"`
		} `xml:"settings"`
		Script string `xml:"Extensions>SetupScript"`
	}
	if err := xml.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range v.Settings {
		for _, c := range s.Component {
			for _, p := range c.Commands {
				n++
				if len(p) > 259 {
					t.Errorf("%d characters: %s", len(p), p)
				}
			}
		}
	}
	if n != 1 || !strings.Contains(v.Script, o.SetupURL) || !strings.Contains(v.Script, "& $f -Token abc123") {
		t.Errorf("%d commands, script:\n%s", n, v.Script)
	}
}

func TestUSBConfig(t *testing.T) {
	o := base()
	o.UILanguage, o.SetupURL = "en-GB", "http://10.20.0.18/setup.ps1"
	b, err := USBConfig(o, false)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		ComputerName string
		Disk         struct{ Wipe bool }
		Join         struct{ Type, Domain, Password string }
		Account      struct {
			Password             string
			BuiltInAdministrator bool
		}
		SetupScript struct{ URL, SHA256 string }
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.ComputerName != "*" || c.Disk.Wipe || c.Join.Type != "domain" || c.Join.Password != "Join-123" ||
		!c.Account.BuiltInAdministrator || c.Account.Password != "Hemligt<1>" || c.SetupScript.URL != o.SetupURL {
		t.Errorf("%s", b)
	}
	o.Join, o.Evaluation = Entra, true
	if b, err = USBConfig(o, true); err != nil || !strings.Contains(string(b), `"imageIndex": 1`) || strings.Contains(string(b), "Join-123") ||
		!strings.Contains(string(b), `"wipe": true`) {
		t.Errorf("%s %v", b, err)
	}
}
