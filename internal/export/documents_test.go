package export

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestDocumentsRoundTrip(t *testing.T) {
	plan, err := NewDocument("crisis-plan", "", `C:\Users\anna\Krisplan åäö.pdf`, []byte("%PDF plan"))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Name != "Krisplan åäö.pdf" || plan.Title != "Krisplan åäö" {
		t.Fatalf("name %q, title %q", plan.Name, plan.Title)
	}
	plan.Publish = true
	other, err := NewDocument("unknown kind", " The  policy ", "policy.txt", []byte("no. 123"))
	if err != nil {
		t.Fatal(err)
	}
	if other.Kind != KindOther || other.Title != "The policy" {
		t.Fatalf("%+v", other)
	}
	in := sample()
	in.Documents = []Document{plan, other}
	for _, pass := range []string{"", "a long passphrase"} {
		var buf bytes.Buffer
		if err := Write(&buf, in, pass); err != nil {
			t.Fatal(err)
		}
		b, err := Read(buf.Bytes(), pass)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Documents) != 2 || string(b.Documents[0].Data) != "%PDF plan" || !b.Documents[0].Publish || b.Documents[1].Publish {
			t.Fatalf("documents: %+v", b.Documents)
		}
	}
	if r := Report(in); !strings.Contains(r, "Krisplan åäö.pdf, for the intranet") {
		t.Fatalf("report:\n%s", r)
	}
}

func TestReadChecksDocuments(t *testing.T) {
	for name, change := range map[string]func(*Document){
		"directory in the name": func(d *Document) { d.Name = "../../etc/passwd" },
		"directory in the ID":   func(d *Document) { d.ID = "../../../x" },
		"wrong checksum":        func(d *Document) { d.Data = []byte("changed") },
	} {
		d, err := NewDocument(KindOther, "", "a.txt", []byte("a"))
		if err != nil {
			t.Fatal(err)
		}
		change(&d)
		in := sample()
		in.Documents = []Document{d}
		var buf bytes.Buffer
		if err := Write(&buf, in, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(buf.Bytes(), ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"": "document", "..": "document", "a/b\\c.pdf": "c.pdf", "x\n<y>.txt": "x__y_.txt",
		strings.Repeat("å", 100) + ".pdf": strings.Repeat("å", 60) + ".pdf",
	} {
		if got := FileName(in); got != want || FileName(got) != got {
			t.Errorf("FileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChecklistTicksOff(t *testing.T) {
	all := Checklist(nil)
	some := Checklist([]Document{{Kind: "network"}, {Kind: "backups"}})
	if len(all) != 10 || len(some) != 6 {
		t.Fatalf("%d and %d items", len(all), len(some))
	}
}

func TestUpdate(t *testing.T) {
	prev := sample()
	prev.Manifest.Created = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	prev.Documents = []Document{{ID: "1"}}
	prev.DHCP = []DHCPScope{{Subnet: "10.0.0.0/24"}}
	prev.Manifest.Sources = append(prev.Manifest.Sources, "entra:x", "dhcp:dhcp01", "axfr:ns1")
	prev.DNS = append(prev.DNS, DNSZone{Name: "exempel.se", Source: "axfr:ns1"})

	// A new directory replaces the old one: people who have left stay away.
	b := New("test")
	b.Manifest.Sources = []string{"ad:corp.exempel.se"}
	b.Users = []User{{UID: "ny"}}
	b.Update(prev)
	if len(b.Users) != 1 || len(b.DHCP) != 1 || len(b.Documents) != 1 || len(b.DNS) != 1 || b.DNS[0].Name != "exempel.se" {
		t.Fatalf("%+v", b)
	}
	if got := strings.Join(b.Manifest.Sources, " "); got != "ad:corp.exempel.se axfr:ns1 dhcp:dhcp01" {
		t.Fatalf("sources: %s", got)
	}
	if len(b.Manifest.Warnings) != 1 || !strings.Contains(b.Manifest.Warnings[0], "Entra ID") {
		t.Fatalf("warnings: %v", b.Manifest.Warnings)
	}

	// Nothing read again: everything is kept, and said to be old.
	b = New("test")
	b.Update(prev)
	if len(b.Users) != len(prev.Users) || len(b.DNS) != 2 || len(b.Manifest.Sources) != 4 ||
		len(b.Manifest.Warnings) != 1 || !strings.Contains(b.Manifest.Warnings[0], "2026-11-01") {
		t.Fatalf("%+v", b.Manifest)
	}
}
