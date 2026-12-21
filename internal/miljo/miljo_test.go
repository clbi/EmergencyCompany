package miljo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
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
		t.Fatalf("wrong content: %+v", f)
	}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The lists are sorted and the file can be read again to the same environment.
	if strings.Index(string(b), "namn: admins") > strings.Index(string(b), "namn: ekonomi") {
		t.Errorf("the groups are not sorted:\n%s", b)
	}
	g, err := Parse(b)
	if err != nil {
		t.Fatalf("the written file cannot be read: %v\n%s", err, b)
	}
	if !Lika(f, g) {
		t.Error("the file changed by being written and read")
	}
	b2, _ := g.Marshal()
	if !bytes.Equal(b, b2) {
		t.Error("the same environment gave different files")
	}
}

func TestSchemaFel(t *testing.T) {
	for _, tc := range []struct{ namn, fil, fel string }{
		{"version", "version: 2\nforetag: {}\n", "version: must be 1"},
		{"saknad", "foretag: {}\n", "version is missing"},
		{"unknown field", "version: 1\nforetag: {}\nskrivare: []\n", "skrivare: unknown field"},
		{"domain", "version: 1\nforetag: {doman: Contoso}\n", "foretag.doman"},
		{"port", "version: 1\nforetag: {}\nbrandvagg: {oppna: [{proto: tcp, port: 70000}]}\n", "brandvagg.oppna[0].port"},
		{"posttyp", "version: 1\nforetag: {}\ndns: {poster: [{namn: a, typ: X, varde: b}]}\n", "dns.poster[0].typ"},
		{"klockslag", "version: 1\nforetag: {}\nbackup: {klockslag: '25:00'}\n", "backup.klockslag"},
		{"lista", "version: 1\nforetag: {}\nanvandare: anna\n", "anvandare: must be a list"},
		{"unknown group", "version: 1\nforetag: {}\nanvandare: [{anvandarnamn: anna, fornamn: A, efternamn: B, grupper: [ekonomi]}]\n", "the group \"ekonomi\", which is not under grupper"},
		{"dubbel", "version: 1\nforetag: {}\ngrupper: [{namn: a}, {namn: a}]\n", "appears twice"},
		{"unknown service", "version: 1\nforetag: {}\nvarder: [{namn: vard2, tjanster: [dns]}]\n", "varder[0].tjanster[0]"},
		{"service twice", "version: 1\nforetag: {}\nvarder: [{namn: vard1, tjanster: [valv]}, {namn: vard2, tjanster: [valv]}]\n", "on both vard1 and vard2"},
	} {
		t.Run(tc.namn, func(t *testing.T) {
			_, err := Parse([]byte(tc.fil))
			if err == nil || !strings.Contains(err.Error(), tc.fel) {
				t.Fatalf("error = %v, want %q", err, tc.fel)
			}
		})
	}
}

// The copy in docs is the one editors and reviewers read.
func TestSchemaKopianIDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/foretaget.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, Schema) {
		t.Fatal("docs/foretaget.schema.json differs from internal/miljo/foretaget.schema.json; copy it")
	}
}

// The fields that answer the plan's questions, and the fixed fields, are in the schema.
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
		t.Errorf("fixed fields in the schema %s, in the code %s", got, want)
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
		`foretag.doman=Change foretag.doman from "contoso.se" to "fabrikam.se"`,
		"dns.poster.intranat A 10.20.0.50=Remove the DNS record intranat A 10.20.0.50",
		"anvandare.anna=Remove anna from ekonomi",
		"anvandare.bo=Add the user bo to ekonomi",
	}
	if strings.Join(desc, "\n") != strings.Join(want, "\n") {
		t.Fatalf("diff:\n%s\nvill ha:\n%s", strings.Join(desc, "\n"), strings.Join(want, "\n"))
	}
	if f := Fasta(got); len(f) != 1 || f[0].Sokvag != "foretag.doman" {
		t.Errorf("fasta = %v", f)
	}
	// Setting a missing domain is answering the plan's question.
	tom := Ny()
	if f := Fasta(Diff(tom, b)); len(f) != 0 {
		t.Errorf("fixed from an empty file = %v", f)
	}
	if m := Meddelande(got); !strings.HasPrefix(m, "Change foretag.doman") || !strings.Contains(m, "- Add the user bo to ekonomi") {
		t.Errorf("meddelande = %q", m)
	}
	if len(Diff(a, a.Kopia())) != 0 {
		t.Error("a copy should not differ")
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
	c1, err := r.Commit(ctx, Gren, "", b, anna, "First version", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	f.Foretag.Namn = "Contoso Sverige AB"
	b2, _ := f.Marshal()
	c2, err := r.Commit(ctx, Gren, c1, b2, Forfattare{Namn: "Conductor", Epost: "d@x"}, "Rename\n\n- more", time.Unix(2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	// A commit on top of an old parent is rejected.
	if _, err := r.Commit(ctx, Gren, c1, b, anna, "krock", time.Time{}); err == nil {
		t.Fatal("commit on top of an old version was accepted")
	}
	if h, _ := r.Head(ctx, Gren); h != c2 {
		t.Fatalf("head = %s, want %s", h, c2)
	}
	got, err := r.Load(ctx, Gren)
	if err != nil || got.Foretag.Namn != "Contoso Sverige AB" {
		t.Fatalf("load: %v %+v", err, got)
	}
	log, err := r.Log(ctx, Gren, 10)
	if err != nil || len(log) != 2 {
		t.Fatalf("log: %v %v", err, log)
	}
	if log[0].Rubrik != "Rename" || log[0].Meddelande != "- more" || log[1].Forfattare != "anna" || log[1].Epost != "anna@contoso.se" || !log[1].Tid.Equal(time.Unix(1000, 0)) {
		t.Errorf("log = %+v", log)
	}
	d, err := r.Show(ctx, c2)
	if err != nil || !strings.Contains(d, "+  namn: Contoso Sverige AB") {
		t.Errorf("show: %v\n%s", err, d)
	}
	// The repo is opened again without being overwritten.
	r2, err := OpenRepo(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := r2.Head(ctx, Gren); h != c2 {
		t.Error("the repo was overwritten when it was opened again")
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
	// Someone else renames main.
	g := f.Kopia()
	g.Foretag.Namn = "Contoso Sverige AB"
	b2, _ := g.Marshal()
	if _, err := r.Commit(ctx, Gren, c1, b2, who, "namn", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// The conductor adds a user based on c1.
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
		t.Errorf("the history is not linear: %+v", log)
	}
	// The same line changed on both sides collides.
	k := f.Kopia()
	k.Foretag.Namn = "Fabrikam"
	b4, _ := k.Marshal()
	if _, err := r.CommitOnto(ctx, Gren, c1, b4, who, "krock", time.Time{}); !errors.Is(err, ErrKrock) {
		t.Fatalf("krock gav %v", err)
	}
	if head, _ := r.Head(ctx, Gren); head != c3 {
		t.Error("main was moved on a collision")
	}
}

func TestFjarr(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	server, _ := OpenRepo(dir + "/server.git")
	local, _ := OpenRepo(dir + "/local.git")
	fj := Fjarr{URL: server.Dir, Anvandare: "dirigenten", Losenord: "pw"}
	who := Forfattare{Namn: "anna", Epost: "a@x"}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	c1, _ := local.Commit(ctx, Gren, "", b, who, "1", time.Time{})
	if err := local.Push(ctx, fj); err != nil {
		t.Fatal(err)
	}
	// A pull request is merged on the server while the conductor makes its own change.
	g := f.Kopia()
	g.Foretag.Namn = "Contoso Sverige AB"
	b2, _ := g.Marshal()
	c2, err := server.Commit(ctx, Gren, c1, b2, who, "namn", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	h := f.Kopia()
	h.DNS.Poster = append(h.DNS.Poster, DNSPost{Namn: "wiki", Typ: "A", Varde: "10.20.0.51"})
	b3, _ := h.Marshal()
	c3, _ := local.Commit(ctx, Gren, c1, b3, Forfattare{Namn: "Conductor", Epost: "d@x"}, "Add wiki", time.Time{})
	if err := local.Push(ctx, fj); err == nil {
		t.Fatal("push over another change was accepted")
	}
	if err := local.Fetch(ctx, fj); err != nil {
		t.Fatal(err)
	}
	rem, _ := local.Head(ctx, RemoteMain)
	if rem != c2 || local.IsAncestor(ctx, c3, rem) || !local.IsAncestor(ctx, c1, rem) {
		t.Fatalf("remote = %s", rem)
	}
	head, skipped, err := local.RebaseOnto(ctx, rem, c3)
	if err != nil || len(skipped) != 0 {
		t.Fatal(err, skipped)
	}
	if err := local.MoveRef(ctx, "refs/heads/"+Gren, head, c3); err != nil {
		t.Fatal(err)
	}
	if err := local.Push(ctx, fj); err != nil {
		t.Fatal(err)
	}
	got, _ := server.Load(ctx, Gren)
	if got.Foretag.Namn != "Contoso Sverige AB" || len(got.DNS.Poster) != 2 {
		t.Fatalf("the server has %+v", got)
	}
	if log, _ := server.Log(ctx, Gren, 1); log[0].Rubrik != "Add wiki" || log[0].Forfattare != "Conductor" {
		t.Errorf("commit = %+v", log[0])
	}
}

func TestMerge(t *testing.T) {
	base, _ := Parse([]byte(exempel))
	ours, theirs := base.Kopia(), base.Kopia()
	ours.Anvandare = append(ours.Anvandare, Anvandare{Anvandarnamn: "bo", Fornamn: "Bo", Efternamn: "Berg"})
	ours.Foretag.Namn = "Contoso Sverige AB"
	theirs.DNS.Poster = append(theirs.DNS.Poster, DNSPost{Namn: "wiki", Typ: "A", Varde: "10.20.0.51"})
	theirs.Anvandare[0].Epost = "anna.a@contoso.se"
	theirs.Backup.Klockslag = "03:00"
	m, err := Merge(base, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if m.Foretag.Namn != "Contoso Sverige AB" || len(m.Anvandare) != 2 || len(m.DNS.Poster) != 2 ||
		m.Backup.Klockslag != "03:00" || m.Foretag.Doman != "contoso.se" {
		t.Fatalf("sammanslaget = %+v", m)
	}
	for _, a := range m.Anvandare {
		if a.Anvandarnamn == "anna" && a.Epost != "anna.a@contoso.se" {
			t.Errorf("anna = %+v", a)
		}
	}
	// Both remove the same item: no collision.
	o2, t2 := base.Kopia(), base.Kopia()
	o2.DNS.Poster, t2.DNS.Poster = nil, nil
	if _, err := Merge(base, o2, t2); err != nil {
		t.Errorf("the same removal gave %v", err)
	}
	// The same user changed in different ways collides.
	o3, t3 := base.Kopia(), base.Kopia()
	o3.Anvandare[0].Epost = "x@contoso.se"
	t3.Anvandare[0].Epost = "y@contoso.se"
	var k *Krock
	if _, err := Merge(base, o3, t3); !errors.As(err, &k) || k.Sokvagar[0] != "anvandare.anna" {
		t.Errorf("krock = %v", err)
	}
}

// A foretaget.yaml from a conductor with a Swedish GUI has Swedish choices.
func TestGamlaSvar(t *testing.T) {
	f, err := Parse([]byte("version: 1\nforetag: {}\nm365: {val: Nej}\nbackup: {moln: 'Ja, en S3-hink med Object Lock'}\nwifi: {ssid: inget}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f.M365.Val != "No" || f.Backup.Moln != "Yes, to an S3 bucket with Object Lock" || f.Wifi.SSID != "none" {
		t.Errorf("svar = %q %q %q", f.M365.Val, f.Backup.Moln, f.Wifi.SSID)
	}
	if NyttSvar("m365.val", "Ja") != "Yes" || NyttSvar("foretag.namn", "Ja") != "Ja" || NyttSvar("wifi.ssid", "Kontoret") != "Kontoret" {
		t.Error("NyttSvar")
	}
}

const exempelKlienter = `version: 1
foretag:
  namn: Contoso AB
  doman: contoso.se
vpn:
  adress: vpn.contoso.se
  enheter:
    - id: "3"
      anvandare: anna
      namn: Annas telefon
      nyckel: AAAA
backup:
  diskar: [EC-BACKUP-2, EC-BACKUP-1]
m365:
  passkey: "Yes, with a passkey via the company sign-in"
klienter:
  uppdateringar: {automatiska: true, timme: 2, skjutUppFunktion: 30}
  register:
    - {nyckel: 'SOFTWARE\Policies\Microsoft\Edge', namn: HomepageLocation, typ: string, varde: 'https://intra.contoso.se'}
  program:
    - {namn: firefox.msi, finnsNyckel: 'SOFTWARE\Mozilla\Mozilla Firefox'}
    - {namn: firefox.pkg, plattform: darwin, finnsFil: /Applications/Firefox.app}
  incheckning: 10
`

// Shares come from the groups (ADR 0013); the rest of ADR 0022's list is in the file.
func TestKlienterVPNOchDiskar(t *testing.T) {
	f, err := Parse([]byte(exempelKlienter))
	if err != nil {
		t.Fatal(err)
	}
	if f.Clients == nil || f.Clients.Updates.Hour != 2 || len(f.Clients.Programs) != 2 || f.Clients.CheckinMinutes != 10 ||
		len(f.VPN.Devices) != 1 || f.M365.Passkey == "" || len(f.Backup.Disks) != 2 {
		t.Fatalf("parsed = %+v", f)
	}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if !Lika(f, g) || g.Backup.Disks[0] != "EC-BACKUP-1" {
		t.Errorf("not the same after a round trip:\n%s", b)
	}

	// Merge keeps the new parts and merges the programs one by one.
	ours, theirs := f.Kopia(), f.Kopia()
	ours.Clients.Programs = append(ours.Clients.Programs, Program{Name: "7zip.msi", DetectFile: `C:\Program Files\7-Zip\7z.exe`})
	theirs.VPN.Devices = nil
	theirs.Clients.Updates.Hour = 4
	m, err := Merge(f, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Clients.Programs) != 3 || m.Clients.Updates.Hour != 4 || len(m.VPN.Devices) != 0 || len(m.Backup.Disks) != 2 ||
		len(m.Clients.Registry) != 1 || m.Clients.CheckinMinutes != 10 {
		t.Errorf("merged = %+v %+v", m, m.Clients)
	}

	// Diff names what changed.
	got := map[string]bool{}
	for _, c := range Diff(f, m) {
		got[c.Sokvag] = true
	}
	for _, want := range []string{"klienter.uppdateringar", "klienter.program.7zip.msi", "vpn.enheter.anna/3"} {
		if !got[want] {
			t.Errorf("diff lacks %s: %v", want, got)
		}
	}
	if d := Diff(Ny(), f); !slices.ContainsFunc(d, func(a Andring) bool { return a.Sokvag == "klienter" }) {
		t.Errorf("setting the policy: %v", d)
	}

	// The schema rejects a registry value outside SOFTWARE and SYSTEM, and the same device twice.
	for _, bad := range []string{
		strings.Replace(exempelKlienter, `'SOFTWARE\Policies\Microsoft\Edge'`, `'HARDWARE\x'`, 1),
		strings.Replace(exempelKlienter, "      nyckel: AAAA\n", "      nyckel: AAAA\n    - {id: \"3\", anvandare: bo, namn: x, nyckel: B}\n", 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// Moving a service gives one change per service, so that only its steps are rerun.
func TestPlacement(t *testing.T) {
	a, err := Parse([]byte("version: 1\nforetag: {}\nvarder: [{namn: vard1}, {namn: vard2, tjanster: [chatt, valv]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p := a.Placement(); p["valv"] != "vard2" || p["chatt"] != "vard2" || p["idp"] != "" {
		t.Fatalf("%v", p)
	}
	b := a.Kopia()
	b.Varder[1].Tjanster = []string{"valv"}
	b.Varder[0].Tjanster = []string{"git"}
	var got []string
	for _, c := range Diff(a, b) {
		if strings.HasPrefix(c.Sokvag, "plats.") {
			got = append(got, c.Sokvag+": "+c.Beskrivning)
		}
	}
	want := []string{"plats.chatt: Move the service chatt back to the router", "plats.git: Move the service git to the host vard1"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// The schema lists the same services as the code.
func TestMovableServicesInSchema(t *testing.T) {
	var s struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Items struct {
					Enum []string `json:"enum"`
				} `json:"items"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(Schema, &s); err != nil {
		t.Fatal(err)
	}
	if got := s.Defs["vard"].Properties["tjanster"].Items.Enum; !slices.Equal(got, MovableServices) {
		t.Fatalf("schema %v, code %v", got, MovableServices)
	}
}
