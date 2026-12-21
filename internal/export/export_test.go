package export

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/csvimport"
)

func sample() *Bundle {
	b := New("test")
	b.Manifest.Sources = []string{"ad:corp.exempel.se"}
	b.Manifest.Suggestions = Suggestions{Company: "Exempel AB", Domain: "exempel.se", Subnet: "10.0.0.0/24"}
	b.Users = []User{
		{UID: "anna.svensson", GivenName: "Anna", Surname: "Svensson", Mail: "anna@exempel.se", Sources: []string{"ad"}},
		{UID: "bertil", GivenName: "Bertil", Surname: "Åberg", Mail: "bertil@exempel.se", Phone: "08-1", Mobile: "070-2", Title: "Finance manager", Groups: []string{"ekonomi"}, Sources: []string{"ad"}},
		{UID: "krbtgt", System: true, Sources: []string{"ad"}},
		{UID: "gammal", GivenName: "Gam", Surname: "Mal", Disabled: true, Sources: []string{"ad"}},
		{UID: "svc", DisplayName: "svc", Sources: []string{"ad"}},
	}
	b.Groups = []Group{
		{Name: "ekonomi", DisplayName: "Ekonomi", Members: []string{"anna.svensson"}, Sources: []string{"ad"}},
		{Name: "domain-users", DisplayName: "Domain Users", System: true, Members: []string{"anna.svensson", "bertil"}, Sources: []string{"ad"}},
	}
	b.DNS = []DNSZone{{Name: "corp.exempel.se", Source: "ad", Records: []DNSRecord{{Name: "intranat", Type: "A", Value: "10.0.0.5"}}}}
	return b
}

func TestRoundTripAndCSV(t *testing.T) {
	for _, pass := range []string{"", "a long passphrase"} {
		var buf bytes.Buffer
		in := sample()
		in.Company = "version: 1\nforetag:\n  namn: Exempel AB\n"
		if err := Write(&buf, in, pass); err != nil {
			t.Fatal(err)
		}
		if got := IsEncrypted(buf.Bytes()); got != (pass != "") {
			t.Fatalf("encrypted=%v with passphrase %q", got, pass)
		}
		if pass != "" {
			if _, err := Read(buf.Bytes(), ""); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("without passphrase: %v", err)
			}
			if _, err := Read(buf.Bytes(), "wrong"); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
		}
		b, err := Read(buf.Bytes(), pass)
		if err != nil {
			t.Fatal(err)
		}
		if b.Company != in.Company {
			t.Fatalf("foretaget.yaml = %q", b.Company)
		}
		if b.Manifest.Suggestions.Domain != "exempel.se" || len(b.Users) != 5 || len(b.DNS) != 1 {
			t.Fatalf("paketet: %+v", b.Manifest)
		}
		// Group membership should go both ways after Normalize.
		for _, u := range b.Users {
			if u.UID == "anna.svensson" && strings.Join(u.Groups, ",") != "domain-users,ekonomi" {
				t.Fatalf("anna: %v", u.Groups)
			}
		}
	}

	data, err := UsersCSV(sample())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csvimport.Parse(bytes.NewReader(data), "exempel.se")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV should have two importable users, got %+v", rows)
	}
	for _, r := range rows {
		if !r.OK() {
			t.Fatalf("rad %+v", r)
		}
	}
	if rows[1].UID != "bertil" || rows[1].Surname != "Åberg" || strings.Join(rows[1].Groups, ",") != "ekonomi" {
		t.Fatalf("bertil: %+v", rows[1])
	}
	if rows[1].Phone != "070-2" || rows[1].Title != "Finance manager" {
		t.Fatalf("bertil's mobile number and role: %+v", rows[1])
	}
	if strings.Contains(string(data), "domain-users") {
		t.Fatal("built-in groups should not be in the CSV")
	}
}

func TestReadRejectsOther(t *testing.T) {
	if _, err := Read([]byte("hej"), ""); err == nil {
		t.Fatal("accepted junk")
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"ASA.Oberg": "asa.oberg", "Åsa Öberg": "asa.oberg", "anna@exempel.se": "anna", "1abc": "u1abc"} {
		if got := UID(in, "", ""); got != want {
			t.Errorf("UID(%q) = %q, vill ha %q", in, got, want)
		}
	}
	if got := UID("!!!", "Anna", "Svensson"); got != "anna.svensson" {
		t.Errorf("reserv: %q", got)
	}
	for in, want := range map[string]string{"Ekonomi & Lön": "ekonomi-lon", "Domain Admins": "domain-admins", "2024 projekt": "g2024-projekt", "!!": ""} {
		if got := GroupName(in); got != want {
			t.Errorf("GroupName(%q) = %q, vill ha %q", in, got, want)
		}
	}
	users := []User{{Mail: "a@exempel.se"}, {Mail: "b@exempel.se"}, {Mail: "c@annat.se"}, {Mail: "d@x.onmicrosoft.com"}}
	if got := MailDomain(users); got != "exempel.se" {
		t.Errorf("MailDomain = %q", got)
	}
}

func TestMerge(t *testing.T) {
	a := sample()
	e := New("")
	e.Manifest.Sources = []string{"entra:exempel.onmicrosoft.com"}
	e.Manifest.Suggestions.TenantDomain = "exempel.onmicrosoft.com"
	e.Users = []User{
		{UID: "anna.svensson", Mobile: "070-1", Sources: []string{"entra"}, Groups: []string{"alla"}},
		{UID: "ny", GivenName: "Ny", Surname: "Person", Sources: []string{"entra"}},
	}
	e.Groups = []Group{{Name: "alla", Kind: "team", Members: []string{"anna.svensson", "ny"}, Sources: []string{"entra"}}}
	a.Merge(e)
	if a.Manifest.Suggestions.TenantDomain == "" || a.Manifest.Suggestions.Company != "Exempel AB" {
		t.Fatalf("suggestions: %+v", a.Manifest.Suggestions)
	}
	var anna *User
	for i := range a.Users {
		if a.Users[i].UID == "anna.svensson" {
			anna = &a.Users[i]
		}
	}
	if anna == nil || anna.Mobile != "070-1" || anna.Mail != "anna@exempel.se" || strings.Join(anna.Sources, ",") != "ad,entra" || strings.Join(anna.Groups, ",") != "alla,domain-users,ekonomi" {
		t.Fatalf("anna: %+v", anna)
	}
	if len(a.Users) != 6 {
		t.Fatalf("%d users", len(a.Users))
	}
	if r := Report(a); !strings.Contains(r, "Exempel AB") || !strings.Contains(r, "COLLECT BY HAND") {
		t.Fatal(r)
	}
}
