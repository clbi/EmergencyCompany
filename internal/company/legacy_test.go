package company

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A version 1 file with Swedish keys.
const oldFile = `version: 1
# The company.
foretag: {namn: Contoso AB, doman: contoso.se}
natverk: {subnat: 10.20.0.0/24, lan: enp2s0}
vpn:
  adress: vpn.contoso.se
  enheter:
    - {id: "1", anvandare: anna, namn: Telefon, nyckel: abc=}
grupper:
  - {namn: ekonomi, beskrivning: Ekonomi}
anvandare:
  - {anvandarnamn: anna, fornamn: Anna, efternamn: Svensson, grupper: [ekonomi]}
brandvagg:
  oppna: [{proto: tcp, port: 443}]
klienter:
  uppdateringar: {automatiska: true, timme: 3, skjutUppFunktion: 30}
  program:
    - {namn: firefox.msi, finnsNyckel: 'SOFTWARE\Mozilla'}
varder:
  - {namn: vard1, tjanster: [valv]}
`

func TestParseOldFormat(t *testing.T) {
	f, err := Parse([]byte(oldFile))
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != Version || f.Company.Name != "Contoso AB" || f.Company.Domain != "contoso.se" || f.Network.Subnet != "10.20.0.0/24" || f.Network.LAN != "enp2s0" {
		t.Errorf("company/network = %+v %+v", f.Company, f.Network)
	}
	if f.VPN.Address != "vpn.contoso.se" || len(f.VPN.Devices) != 1 || f.VPN.Devices[0] != (VPNDevice{ID: "1", User: "anna", Name: "Telefon", PublicKey: "abc="}) {
		t.Errorf("vpn = %+v", f.VPN)
	}
	if len(f.Users) != 1 || f.Users[0].Username != "anna" || f.Users[0].GivenName != "Anna" || len(f.Users[0].Groups) != 1 || len(f.Groups) != 1 {
		t.Errorf("users/groups = %+v %+v", f.Users, f.Groups)
	}
	if len(f.Firewall.Open) != 1 || f.Firewall.Open[0].Port != 443 {
		t.Errorf("firewall = %+v", f.Firewall)
	}
	if !f.Clients.Updates.Automatic || f.Clients.Updates.Hour != 3 || f.Clients.Updates.DeferFeatureDays != 30 ||
		len(f.Clients.Programs) != 1 || f.Clients.Programs[0].DetectKey != `SOFTWARE\Mozilla` {
		t.Errorf("clients = %+v", f.Clients)
	}
	if p := f.Placement(); p["vault"] != "vard1" {
		t.Errorf("placement = %v", p)
	}
	// Written back, it has English keys only.
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"foretag", "anvandare", "natverk", "enheter", "varder"} {
		if strings.Contains(string(b), old+":") {
			t.Errorf("written file still has %s:\n%s", old, b)
		}
	}
}

func TestUpgradeLeavesNewFormat(t *testing.T) {
	in := []byte("version: 2\ncompany: {name: Contoso AB}\n")
	out, err := upgrade(in)
	if err != nil || string(out) != string(in) {
		t.Errorf("upgrade changed a version 2 file: %v\n%s", err, out)
	}
}

func TestQuestionID(t *testing.T) {
	for old, want := range map[string]string{"foretag.doman": "company.domain", "vard.kod": "host.code", "wifi.ssid": "wifi.ssid", "company.name": "company.name"} {
		if got := QuestionID(old); got != want {
			t.Errorf("QuestionID(%q) = %q, want %q", old, got, want)
		}
	}
}

// A commit from before the rename has foretaget.yaml; Read still finds it,
// and the next commit replaces it with company.yaml.
func TestRepoReadsOldFileName(t *testing.T) {
	ctx := context.Background()
	r, err := OpenRepo(t.TempDir() + "/miljo.git")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := r.git(ctx, []byte(oldFile), nil, "hash-object", "-w", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := r.git(ctx, []byte(fmt.Sprintf("100644 blob %s\t%s\n", strings.TrimSpace(blob), OldFileName)), nil, "mktree")
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@x", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@x"}
	c, err := r.git(ctx, []byte("old\n"), env, "commit-tree", strings.TrimSpace(tree))
	if err != nil {
		t.Fatal(err)
	}
	c = strings.TrimSpace(c)
	if _, err := r.git(ctx, nil, nil, "update-ref", "refs/heads/"+Branch, c); err != nil {
		t.Fatal(err)
	}
	f, err := r.Load(ctx, Branch)
	if err != nil || f.Company.Name != "Contoso AB" {
		t.Fatalf("load of old commit: %v %+v", err, f)
	}
	b, _ := f.Marshal()
	c2, err := r.Commit(ctx, Branch, c, b, Author{Name: "Conductor", Email: "d@x"}, "English keys", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := r.git(ctx, nil, nil, "ls-tree", "--name-only", c2); err != nil || !strings.Contains(out, FileName) || strings.Contains(out, OldFileName) {
		t.Errorf("tree after commit: %v %q", err, out)
	}
	if d, err := r.Show(ctx, c2); err != nil || !strings.Contains(d, "+company:") {
		t.Errorf("show: %v\n%s", err, d)
	}
}

// Today's format with the services' Swedish names (ADR 0053).
func TestOldServiceNames(t *testing.T) {
	f, err := Parse([]byte("version: 2\ncompany: {}\nhosts:\n  - {name: vard1, services: [chatt, filserver, klienthantering, valv]}\nwaf: {apps: {chatt: detect, id: \"off\"}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := f.Placement()
	for _, n := range []string{"chat", "fileserver", "clientmgmt", "vault"} {
		if p[n] != "vard1" {
			t.Errorf("%s is placed on %q", n, p[n])
		}
	}
	if f.WAF.ModeOf("chat") != WAFDetect || f.WAF.ModeOf("id") != WAFOff {
		t.Errorf("waf = %+v", f.WAF)
	}
}
