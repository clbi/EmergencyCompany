package csvimport

import (
	"strings"
	"testing"
)

func TestParseSwedishExcel(t *testing.T) {
	in := "\xef\xbb\xbfFörnamn;Efternamn;E-post;Grupper\n" +
		"Åsa;Öberg;;ekonomi, ledning\n" +
		"Anna Maria;Svensson;anna@foretaget.se;sälj\n" +
		"Anna;Svensson;;\n" +
		";Saknar;;\n" +
		"\n" +
		"Per;Ek;inte-en-adress;\n"
	rows, err := Parse(strings.NewReader(in), "exempel.se")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("%d rader: %+v", len(rows), rows)
	}
	r := rows[0]
	if r.UID != "asa.oberg" || r.Mail != "asa.oberg@exempel.se" || strings.Join(r.Groups, ",") != "ekonomi,ledning" || !r.OK() || r.Line != 2 {
		t.Fatalf("rad 1: %+v", r)
	}
	if rows[1].UID != "anna.svensson" || rows[1].Mail != "anna@foretaget.se" || rows[1].Groups[0] != "salj" {
		t.Fatalf("rad 2: %+v", rows[1])
	}
	if rows[2].UID != "anna.svensson2" || rows[2].Mail != "anna.svensson2@exempel.se" {
		t.Fatalf("dubblett: %+v", rows[2])
	}
	if rows[3].OK() {
		t.Fatal("row without first name accepted")
	}
	if rows[4].OK() || rows[4].Line != 7 {
		t.Fatalf("invalid email: %+v", rows[4])
	}
}

func TestParseCommaWithExplicitUID(t *testing.T) {
	in := "givenName,surname,uid\nBo,Berg,bo\nBo,Bergman,bo\n"
	rows, err := Parse(strings.NewReader(in), "")
	if err != nil {
		t.Fatal(err)
	}
	if !rows[0].OK() || rows[1].OK() {
		t.Fatalf("a duplicate with a given username should be an error: %+v", rows)
	}
}

func TestParsePhoneAndRole(t *testing.T) {
	for _, header := range []string{"Förnamn;Efternamn;Mobil;Befattning", "first name;last name;phone;role"} {
		rows, err := Parse(strings.NewReader(header+"\nAnna;Berg;070-1;Ekonomichef\n"), "")
		if err != nil || rows[0].Phone != "070-1" || rows[0].Title != "Ekonomichef" {
			t.Errorf("%s: %+v %v", header, rows, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"", "namn;efternamn\nx;y\n", "förnamn;efternamn\n"} {
		if _, err := Parse(strings.NewReader(in), ""); err == nil {
			t.Errorf("accepted: %q", in)
		}
	}
}

func TestSuggestUID(t *testing.T) {
	cases := map[[2]string]string{
		{"Åsa", "Öberg"}:            "asa.oberg",
		{"Lars-Erik", "von Ahn"}:    "lars-erik.von-ahn",
		{"Zoë", "Ødegård"}:          "zoe.odegard",
		{"Karl Johan", "Andersson"}: "karl.andersson",
	}
	for in, want := range cases {
		if got := SuggestUID(in[0], in[1]); got != want {
			t.Errorf("%v: %q, ville %q", in, got, want)
		}
	}
}
