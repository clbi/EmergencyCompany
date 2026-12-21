package company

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
	if f.Company.Domain != "contoso.se" || len(f.Users) != 1 || f.DNS.Records[0].Value != "10.20.0.50" {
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
	if !Equal(f, g) {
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
	f := New()
	for _, fl := range Answers {
		fl.Set(f, "x")
	}
	j, err := toJSONValue(mustMap(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range Validate(j) {
		if strings.Contains(e, "okänt fält") {
			t.Error(e)
		}
	}
	var fasta []string
	for _, fl := range Answers {
		if fl.Fixed {
			fasta = append(fasta, fl.Path)
		}
	}
	if got, want := strings.Join(FixedPaths(), ","), strings.Join(fasta, ","); got != "foretag.doman,natverk.subnat,windows.anslutning" || want != "foretag.doman,natverk.subnat,windows.anslutning" {
		t.Errorf("fixed fields in the schema %s, in the code %s", got, want)
	}
}

func mustMap(t *testing.T, f *Description) any {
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
	f := New()
	f.SetAnswers(map[string]string{"foretag.doman": "contoso.se", "backup.moln.hink": "b", "vard.kod": "123"})
	if f.Company.Domain != "contoso.se" || f.Backup.Bucket != "b" {
		t.Fatalf("%+v", f)
	}
	got := f.AnswersInFile()
	if len(got) != 2 || got["backup.moln.hink"] != "b" {
		t.Fatalf("svar = %v", got)
	}
}

func TestDiff(t *testing.T) {
	a, _ := Parse([]byte(exempel))
	b := a.Copy()
	b.Users = append(b.Users, User{Username: "bo", GivenName: "Bo", Surname: "Berg", Groups: []string{"ekonomi"}})
	b.Users[0].Groups = []string{"admins"}
	b.Company.Domain = "fabrikam.se"
	b.DNS.Records = nil
	got := Diff(a, b)
	var desc []string
	for _, c := range got {
		desc = append(desc, c.Path+"="+c.Description)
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
	if f := FixedChanges(got); len(f) != 1 || f[0].Path != "foretag.doman" {
		t.Errorf("fasta = %v", f)
	}
	// Setting a missing domain is answering the plan's question.
	tom := New()
	if f := FixedChanges(Diff(tom, b)); len(f) != 0 {
		t.Errorf("fixed from an empty file = %v", f)
	}
	if m := CommitMessage(got); !strings.HasPrefix(m, "Change foretag.doman") || !strings.Contains(m, "- Add the user bo to ekonomi") {
		t.Errorf("meddelande = %q", m)
	}
	if len(Diff(a, a.Copy())) != 0 {
		t.Error("a copy should not differ")
	}
}

func TestRepo(t *testing.T) {
	ctx := context.Background()
	r, err := OpenRepo(t.TempDir() + "/miljo.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Head(ctx, Branch); err != ErrEmpty {
		t.Fatalf("tomt repo: %v", err)
	}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	anna := Author{Name: "anna", Email: "anna@contoso.se"}
	c1, err := r.Commit(ctx, Branch, "", b, anna, "First version", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	f.Company.Name = "Contoso Sverige AB"
	b2, _ := f.Marshal()
	c2, err := r.Commit(ctx, Branch, c1, b2, Author{Name: "Conductor", Email: "d@x"}, "Rename\n\n- more", time.Unix(2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	// A commit on top of an old parent is rejected.
	if _, err := r.Commit(ctx, Branch, c1, b, anna, "krock", time.Time{}); err == nil {
		t.Fatal("commit on top of an old version was accepted")
	}
	if h, _ := r.Head(ctx, Branch); h != c2 {
		t.Fatalf("head = %s, want %s", h, c2)
	}
	got, err := r.Load(ctx, Branch)
	if err != nil || got.Company.Name != "Contoso Sverige AB" {
		t.Fatalf("load: %v %+v", err, got)
	}
	log, err := r.Log(ctx, Branch, 10)
	if err != nil || len(log) != 2 {
		t.Fatalf("log: %v %v", err, log)
	}
	if log[0].Subject != "Rename" || log[0].Message != "- more" || log[1].Author != "anna" || log[1].Email != "anna@contoso.se" || !log[1].Time.Equal(time.Unix(1000, 0)) {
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
	if h, _ := r2.Head(ctx, Branch); h != c2 {
		t.Error("the repo was overwritten when it was opened again")
	}
}

func TestCommitOnto(t *testing.T) {
	ctx := context.Background()
	r, err := OpenRepo(t.TempDir() + "/miljo.git")
	if err != nil {
		t.Fatal(err)
	}
	who := Author{Name: "anna", Email: "a@x"}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	c1, _ := r.Commit(ctx, Branch, "", b, who, "1", time.Time{})
	// Someone else renames main.
	g := f.Copy()
	g.Company.Name = "Contoso Sverige AB"
	b2, _ := g.Marshal()
	if _, err := r.Commit(ctx, Branch, c1, b2, who, "namn", time.Time{}); err != nil {
		t.Fatal(err)
	}
	// The conductor adds a user based on c1.
	h := f.Copy()
	h.Users = append(h.Users, User{Username: "bo", GivenName: "Bo", Surname: "Berg"})
	b3, _ := h.Marshal()
	c3, err := r.CommitOnto(ctx, Branch, c1, b3, who, "bo", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Load(ctx, c3)
	if err != nil || got.Company.Name != "Contoso Sverige AB" || len(got.Users) != 2 {
		t.Fatalf("sammanslaget: %v %+v", err, got)
	}
	if log, _ := r.Log(ctx, Branch, 5); len(log) != 3 || len(log[0].Parents) != 1 {
		t.Errorf("the history is not linear: %+v", log)
	}
	// The same line changed on both sides collides.
	k := f.Copy()
	k.Company.Name = "Fabrikam"
	b4, _ := k.Marshal()
	if _, err := r.CommitOnto(ctx, Branch, c1, b4, who, "krock", time.Time{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("krock gav %v", err)
	}
	if head, _ := r.Head(ctx, Branch); head != c3 {
		t.Error("main was moved on a collision")
	}
}

func TestFjarr(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	server, _ := OpenRepo(dir + "/server.git")
	local, _ := OpenRepo(dir + "/local.git")
	fj := Remote{URL: server.Dir, Users: "dirigenten", Password: "pw"}
	who := Author{Name: "anna", Email: "a@x"}
	f, _ := Parse([]byte(exempel))
	b, _ := f.Marshal()
	c1, _ := local.Commit(ctx, Branch, "", b, who, "1", time.Time{})
	if err := local.Push(ctx, fj); err != nil {
		t.Fatal(err)
	}
	// A pull request is merged on the server while the conductor makes its own change.
	g := f.Copy()
	g.Company.Name = "Contoso Sverige AB"
	b2, _ := g.Marshal()
	c2, err := server.Commit(ctx, Branch, c1, b2, who, "namn", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	h := f.Copy()
	h.DNS.Records = append(h.DNS.Records, DNSPost{Name: "wiki", Type: "A", Value: "10.20.0.51"})
	b3, _ := h.Marshal()
	c3, _ := local.Commit(ctx, Branch, c1, b3, Author{Name: "Conductor", Email: "d@x"}, "Add wiki", time.Time{})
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
	if err := local.MoveRef(ctx, "refs/heads/"+Branch, head, c3); err != nil {
		t.Fatal(err)
	}
	if err := local.Push(ctx, fj); err != nil {
		t.Fatal(err)
	}
	got, _ := server.Load(ctx, Branch)
	if got.Company.Name != "Contoso Sverige AB" || len(got.DNS.Records) != 2 {
		t.Fatalf("the server has %+v", got)
	}
	if log, _ := server.Log(ctx, Branch, 1); log[0].Subject != "Add wiki" || log[0].Author != "Conductor" {
		t.Errorf("commit = %+v", log[0])
	}
}

func TestMerge(t *testing.T) {
	base, _ := Parse([]byte(exempel))
	ours, theirs := base.Copy(), base.Copy()
	ours.Users = append(ours.Users, User{Username: "bo", GivenName: "Bo", Surname: "Berg"})
	ours.Company.Name = "Contoso Sverige AB"
	theirs.DNS.Records = append(theirs.DNS.Records, DNSPost{Name: "wiki", Type: "A", Value: "10.20.0.51"})
	theirs.Users[0].Email = "anna.a@contoso.se"
	theirs.Backup.Time = "03:00"
	m, err := Merge(base, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if m.Company.Name != "Contoso Sverige AB" || len(m.Users) != 2 || len(m.DNS.Records) != 2 ||
		m.Backup.Time != "03:00" || m.Company.Domain != "contoso.se" {
		t.Fatalf("sammanslaget = %+v", m)
	}
	for _, a := range m.Users {
		if a.Username == "anna" && a.Email != "anna.a@contoso.se" {
			t.Errorf("anna = %+v", a)
		}
	}
	// Both remove the same item: no collision.
	o2, t2 := base.Copy(), base.Copy()
	o2.DNS.Records, t2.DNS.Records = nil, nil
	if _, err := Merge(base, o2, t2); err != nil {
		t.Errorf("the same removal gave %v", err)
	}
	// The same user changed in different ways collides.
	o3, t3 := base.Copy(), base.Copy()
	o3.Users[0].Email = "x@contoso.se"
	t3.Users[0].Email = "y@contoso.se"
	var k *Conflict
	if _, err := Merge(base, o3, t3); !errors.As(err, &k) || k.Paths[0] != "anvandare.anna" {
		t.Errorf("krock = %v", err)
	}
}

// A foretaget.yaml from a conductor with a Swedish GUI has Swedish choices.
func TestGamlaSvar(t *testing.T) {
	f, err := Parse([]byte("version: 1\nforetag: {}\nm365: {val: Nej}\nbackup: {moln: 'Ja, en S3-hink med Object Lock'}\nwifi: {ssid: inget}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f.M365.Choice != "No" || f.Backup.Cloud != "Yes, to an S3 bucket with Object Lock" || f.Wifi.SSID != "none" {
		t.Errorf("svar = %q %q %q", f.M365.Choice, f.Backup.Cloud, f.Wifi.SSID)
	}
	if NewAnswer("m365.val", "Ja") != "Yes" || NewAnswer("foretag.namn", "Ja") != "Ja" || NewAnswer("wifi.ssid", "Kontoret") != "Kontoret" {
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
  apps: [Mozilla.Firefox, 7zip.7zip]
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
	if !Equal(f, g) || g.Backup.Disks[0] != "EC-BACKUP-1" {
		t.Errorf("not the same after a round trip:\n%s", b)
	}

	// Merge keeps the new parts and merges the programs one by one.
	ours, theirs := f.Copy(), f.Copy()
	ours.Clients.Programs = append(ours.Clients.Programs, Program{Name: "7zip.msi", DetectFile: `C:\Program Files\7-Zip\7z.exe`})
	ours.Clients.Apps = append(ours.Clients.Apps, "VideoLAN.VLC")
	theirs.Clients.Apps = []string{"Mozilla.Firefox"}
	theirs.VPN.Devices = nil
	theirs.Clients.Updates.Hour = 4
	m, err := Merge(f, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Clients.Apps, []string{"Mozilla.Firefox", "VideoLAN.VLC"}) {
		t.Errorf("merged apps = %v", m.Clients.Apps)
	}
	if len(m.Clients.Programs) != 3 || m.Clients.Updates.Hour != 4 || len(m.VPN.Devices) != 0 || len(m.Backup.Disks) != 2 ||
		len(m.Clients.Registry) != 1 || m.Clients.CheckinMinutes != 10 {
		t.Errorf("merged = %+v %+v", m, m.Clients)
	}

	// Diff names what changed.
	got := map[string]bool{}
	for _, c := range Diff(f, m) {
		got[c.Path] = true
	}
	for _, want := range []string{"klienter.uppdateringar", "klienter.program.7zip.msi", "klienter.apps.VideoLAN.VLC", "vpn.enheter.anna/3"} {
		if !got[want] {
			t.Errorf("diff lacks %s: %v", want, got)
		}
	}
	if d := Diff(New(), f); !slices.ContainsFunc(d, func(a Change) bool { return a.Path == "klienter" }) {
		t.Errorf("setting the policy: %v", d)
	}

	// The schema rejects a registry value outside SOFTWARE and SYSTEM, and the same device twice.
	for _, bad := range []string{
		strings.Replace(exempelKlienter, "7zip.7zip", "Mozilla.Firefox", 1),
		strings.Replace(exempelKlienter, "7zip.7zip", "'--force'", 1),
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
	b := a.Copy()
	b.Hosts[1].Services = []string{"valv"}
	b.Hosts[0].Services = []string{"git"}
	var got []string
	for _, c := range Diff(a, b) {
		if strings.HasPrefix(c.Path, "plats.") {
			got = append(got, c.Path+": "+c.Description)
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
