package winunattend

import (
	"encoding/xml"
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
		"Exempel &amp; Co", "Hemligt&lt;1&gt;", "HideOnlineAccountScreens", GenericProKey,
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
	if !strings.Contains(s, "<Key>/IMAGE/INDEX</Key><Value>1</Value>") {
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
