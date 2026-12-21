package miljo

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

const exempel = `version: 1
foretag:
  namn: Contoso AB
  doman: contoso.se
natverk:
  subnat: 10.20.0.0/24
dns:
  poster:
    - {namn: intranat, typ: A, varde: 10.20.0.50}
backup:
  klockslag: "02:30"
grupper:
  - namn: ekonomi
  - namn: admins
anvandare:
  - anvandarnamn: anna
    fornamn: Anna
    efternamn: Andersson
    epost: anna@contoso.se
    grupper: [ekonomi, admins]
`

func TestParseOchMarshal(t *testing.T) {
	f, err := Parse([]byte(exempel))
	if err != nil {
		t.Fatal(err)
	}
	if f.Foretag.Doman != "contoso.se" || len(f.Anvandare) != 1 || f.DNS.Poster[0].Varde != "10.20.0.50" {
		t.Fatalf("fel innehåll: %+v", f)
	}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Listorna sorteras och filen kan läsas igen till samma miljö.
	if strings.Index(string(b), "namn: admins") > strings.Index(string(b), "namn: ekonomi") {
		t.Errorf("grupperna är inte sorterade:\n%s", b)
	}
	g, err := Parse(b)
	if err != nil {
		t.Fatalf("den skrivna filen går inte att läsa: %v\n%s", err, b)
	}
	if !Lika(f, g) {
		t.Error("filen ändrades av att skrivas och läsas")
	}
	b2, _ := g.Marshal()
	if !bytes.Equal(b, b2) {
		t.Error("samma miljö gav olika filer")
	}
}

func TestSchemaFel(t *testing.T) {
	for _, tc := range []struct{ namn, fil, fel string }{
		{"version", "version: 2\nforetag: {}\n", "version: måste vara 1"},
		{"saknad", "foretag: {}\n", "version saknas"},
		{"okänt fält", "version: 1\nforetag: {}\nskrivare: []\n", "skrivare: okänt fält"},
		{"domän", "version: 1\nforetag: {doman: Contoso}\n", "foretag.doman"},
		{"port", "version: 1\nforetag: {}\nbrandvagg: {oppna: [{proto: tcp, port: 70000}]}\n", "brandvagg.oppna[0].port"},
		{"posttyp", "version: 1\nforetag: {}\ndns: {poster: [{namn: a, typ: X, varde: b}]}\n", "dns.poster[0].typ"},
		{"klockslag", "version: 1\nforetag: {}\nbackup: {klockslag: '25:00'}\n", "backup.klockslag"},
		{"lista", "version: 1\nforetag: {}\nanvandare: anna\n", "anvandare: ska vara en lista"},
		{"okänd grupp", "version: 1\nforetag: {}\nanvandare: [{anvandarnamn: anna, fornamn: A, efternamn: B, grupper: [ekonomi]}]\n", "gruppen \"ekonomi\" som inte finns"},
		{"dubbel", "version: 1\nforetag: {}\ngrupper: [{namn: a}, {namn: a}]\n", "finns två gånger"},
	} {
		t.Run(tc.namn, func(t *testing.T) {
			_, err := Parse([]byte(tc.fil))
			if err == nil || !strings.Contains(err.Error(), tc.fel) {
				t.Fatalf("fel = %v, vill ha %q", err, tc.fel)
			}
		})
	}
}

// Kopian i docs är den som editorer och granskare läser.
func TestSchemaKopianIDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/foretaget.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, Schema) {
		t.Fatal("docs/foretaget.schema.json skiljer sig från internal/miljo/foretaget.schema.json; kopiera den")
	}
}

// Fälten som besvarar planens frågor, och de fasta fälten, finns i schemat.
func TestSvarenStammerMedSchemat(t *testing.T) {
	f := Ny()
	for _, fl := range Svar {
		fl.Set(f, "x")
	}
	j, err := toJSONValue(mustMap(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range Validera(j) {
		if strings.Contains(e, "okänt fält") {
			t.Error(e)
		}
	}
	var fasta []string
	for _, fl := range Svar {
		if fl.Fast {
			fasta = append(fasta, fl.Sokvag)
		}
	}
	if got, want := strings.Join(FastaSokvagar(), ","), strings.Join(fasta, ","); got != "foretag.doman,natverk.subnat,windows.anslutning" || want != "foretag.doman,natverk.subnat,windows.anslutning" {
		t.Errorf("fasta fält i schemat %s, i koden %s", got, want)
	}
}

func mustMap(t *testing.T, f *Foretaget) any {
	t.Helper()
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseAny(b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestSvar(t *testing.T) {
	f := Ny()
	f.SattSvar(map[string]string{"foretag.doman": "contoso.se", "backup.moln.hink": "b", "vard.kod": "123"})
	if f.Foretag.Doman != "contoso.se" || f.Backup.Hink != "b" {
		t.Fatalf("%+v", f)
	}
	got := f.SvarIFilen()
	if len(got) != 2 || got["backup.moln.hink"] != "b" {
		t.Fatalf("svar = %v", got)
	}
}

func TestDiff(t *testing.T) {
	a, _ := Parse([]byte(exempel))
	b := a.Kopia()
	b.Anvandare = append(b.Anvandare, Anvandare{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg", Grupper: []string{"ekonomi"}})
	b.Anvandare[0].Grupper = []string{"admins"}
	b.Foretag.Doman = "fabrikam.se"
	b.DNS.Poster = nil
	got := Diff(a, b)
	var desc []string
	for _, c := range got {
		desc = append(desc, c.Sokvag+"="+c.Beskrivning)
	}
	want := []string{
		`foretag.doman=Ändra foretag.doman från "contoso.se" till "fabrikam.se"`,
		"dns.poster.intranat A 10.20.0.50=Ta bort DNS-posten intranat A 10.20.0.50",
		"anvandare.anna=Ta bort anna ur ekonomi",
		"anvandare.bo=Lägg till användaren bo i ekonomi",
	}
	if strings.Join(desc, "\n") != strings.Join(want, "\n") {
		t.Fatalf("diff:\n%s\nvill ha:\n%s", strings.Join(desc, "\n"), strings.Join(want, "\n"))
	}
	if f := Fasta(got); len(f) != 1 || f[0].Sokvag != "foretag.doman" {
		t.Errorf("fasta = %v", f)
	}
	if m := Meddelande(got); !strings.HasPrefix(m, "Ändra foretag.doman") || !strings.Contains(m, "- Lägg till användaren bo i ekonomi") {
		t.Errorf("meddelande = %q", m)
	}
	if len(Diff(a, a.Kopia())) != 0 {
		t.Error("en kopia ska inte skilja sig")
	}
}

func TestRepo(t *testing.T) {
	ctx := context.Background()
	r, err := OpenRepo(t.TempDir() + "/miljo.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Head(ctx, Gren); err != ErrTomt {
		t.Fatalf("tomt repo: %v", err)
	}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	anna := Forfattare{Namn: "anna", Epost: "anna@contoso.se"}
	c1, err := r.Commit(ctx, Gren, "", b, anna, "Första versionen", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	f.Foretag.Namn = "Contoso Sverige AB"
	b2, _ := f.Marshal()
	c2, err := r.Commit(ctx, Gren, c1, b2, Forfattare{Namn: "Dirigenten", Epost: "d@x"}, "Byt namn\n\n- mer", time.Unix(2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	// En commit ovanpå en gammal förälder avvisas.
	if _, err := r.Commit(ctx, Gren, c1, b, anna, "krock", time.Time{}); err == nil {
		t.Fatal("commit ovanpå en gammal version godtogs")
	}
	if h, _ := r.Head(ctx, Gren); h != c2 {
		t.Fatalf("head = %s, vill ha %s", h, c2)
	}
	got, err := r.Load(ctx, Gren)
	if err != nil || got.Foretag.Namn != "Contoso Sverige AB" {
		t.Fatalf("load: %v %+v", err, got)
	}
	log, err := r.Log(ctx, Gren, 10)
	if err != nil || len(log) != 2 {
		t.Fatalf("log: %v %v", err, log)
	}
	if log[0].Rubrik != "Byt namn" || log[0].Meddelande != "- mer" || log[1].Forfattare != "anna" || log[1].Epost != "anna@contoso.se" || !log[1].Tid.Equal(time.Unix(1000, 0)) {
		t.Errorf("log = %+v", log)
	}
	d, err := r.Show(ctx, c2)
	if err != nil || !strings.Contains(d, "+  namn: Contoso Sverige AB") {
		t.Errorf("show: %v\n%s", err, d)
	}
	// Repot öppnas igen utan att skrivas över.
	r2, err := OpenRepo(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := r2.Head(ctx, Gren); h != c2 {
		t.Error("repot skrevs över när det öppnades igen")
	}
}

func TestCommitOnto(t *testing.T) {
	ctx := context.Background()
	r, err := OpenRepo(t.TempDir() + "/miljo.git")
	if err != nil {
		t.Fatal(err)
	}
	who := Forfattare{Namn: "anna", Epost: "a@x"}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	c1, _ := r.Commit(ctx, Gren, "", b, who, "1", time.Time{})
	// Någon annan byter namn på main.
	g := f.Kopia()
	g.Foretag.Namn = "Contoso Sverige AB"
	b2, _ := g.Marshal()
	if _, err := r.Commit(ctx, Gren, c1, b2, who, "namn", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Dirigenten lägger till en användare utifrån c1.
	h := f.Kopia()
	h.Anvandare = append(h.Anvandare, Anvandare{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg"})
	b3, _ := h.Marshal()
	c3, err := r.CommitOnto(ctx, Gren, c1, b3, who, "bo", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Load(ctx, c3)
	if err != nil || got.Foretag.Namn != "Contoso Sverige AB" || len(got.Anvandare) != 2 {
		t.Fatalf("sammanslaget: %v %+v", err, got)
	}
	if log, _ := r.Log(ctx, Gren, 5); len(log) != 3 || len(log[0].Foraldrar) != 1 {
		t.Errorf("historiken är inte rak: %+v", log)
	}
	// Samma rad ändrad på båda håll krockar.
	k := f.Kopia()
	k.Foretag.Namn = "Fabrikam"
	b4, _ := k.Marshal()
	if _, err := r.CommitOnto(ctx, Gren, c1, b4, who, "krock", time.Time{}); err != ErrKrock {
		t.Fatalf("krock gav %v", err)
	}
	if head, _ := r.Head(ctx, Gren); head != c3 {
		t.Error("main flyttades vid krock")
	}
}
