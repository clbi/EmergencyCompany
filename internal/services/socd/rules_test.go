package socd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/pki"
)

func TestInstallRules(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, RulesDir, "gammal.yml")
	own := filepath.Join(dir, "egen.yml")
	_ = os.MkdirAll(filepath.Dir(stale), 0o750)
	_ = os.WriteFile(stale, []byte("id: gammal"), 0o640)
	_ = os.WriteFile(own, []byte("id: egen"), 0o640)
	if err := InstallRules(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("gammal grundregel låg kvar")
	}
	if _, err := os.Stat(own); err != nil {
		t.Fatal("egen regel togs bort")
	}
	if _, err := os.Stat(filepath.Join(dir, RulesDir, "inloggning.yml")); err != nil {
		t.Fatal(err)
	}
}

// TestRulesWithRealSocd skickar loggrader som tjänsterna skriver dem till en
// riktig socd med grundreglerna och kontrollerar vilka larm som kommer.
// Kräver EC_SOCD_BIN (make socd).
func TestRulesWithRealSocd(t *testing.T) {
	bin := os.Getenv("EC_SOCD_BIN")
	if bin == "" {
		t.Skip("EC_SOCD_BIN är inte satt")
	}
	dir := t.TempDir()
	if err := InstallRules(filepath.Join(dir, "rules")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "rules", "check", "-rules", filepath.Join(dir, "rules")).CombinedOutput(); err != nil {
		t.Fatalf("reglerna är ogiltiga: %v\n%s", err, out)
	}

	ca, _ := pki.NewCA("Test CA")
	srv, _ := ca.IssueKeyPair("soc", pki.Server, []string{"soc.exempel.se"}, time.Hour)
	cli, _ := ca.IssueKeyPair("vm", pki.Client, nil, time.Hour)
	write := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	key := func(c any) []byte { b, _ := pki.EncodeKey(c.(*ecdsa.PrivateKey)); return b }
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	data := filepath.Join(dir, "data")
	cmd := exec.Command(bin, "serve", "-data", data, "-tls", addr, "-web", "", "-rules", filepath.Join(dir, "rules"),
		"-cert", write("tls.crt", pki.EncodeCert(srv.Leaf)), "-key", write("tls.key", key(srv.PrivateKey)),
		"-client-ca", write("ca.crt", pki.EncodeCert(ca.Cert)), "-ha-webhook-file", filepath.Join(dir, "ha"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	exp, _ := logging.NewExporter(t.TempDir(), "vardagent")
	exp.SetHostname("vm")
	defer exp.Close()
	_ = exp.Configure(logging.Settings{Address: addr, ServerName: "soc.exempel.se", CA: string(pki.EncodeCert(ca.Cert)),
		Cert: string(pki.EncodeCert(cli.Leaf)), Key: string(key(cli.PrivateKey))})
	rec := func(app, level, msg string, attrs map[string]any) {
		if err := exp.Write(logging.Record{Time: time.Now(), App: app, Level: level, Msg: msg, Attrs: attrs}); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		rec("ec-idp", "WARN", "misslyckad inloggning", map[string]any{"användare": "anna", "app": "mattermost", "component": "idp"})
		rec("dirigent", "WARN", "fel inloggningskod till GUI:t", map[string]any{"från": "10.20.0.100:5555", "component": "dirigent"})
		rec("sshd", "INFO", "Failed password for root from 203.0.113.9 port 4242 ssh2", nil)
	}
	for i := range 10 {
		rec("ec-filserver", "WARN", "misslyckad inloggning", map[string]any{"uid": "frida", "klient": "10.20.0.101", "orsak": "NT_STATUS_WRONG_PASSWORD", "component": "filserver"})
		rec("ec-filserver", "INFO", "fil omdöpt", map[string]any{"uid": "gustav", "klient": "10.20.0.102", "utdelning": "ekonomi",
			"sökväg": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx", i), "component": "filserver"})
	}
	for i := range 200 {
		rec("ec-filserver", "INFO", "fil omdöpt", map[string]any{"uid": "hanna", "klient": "10.20.0.103", "utdelning": "ekonomi",
			"sökväg": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx", i), "ny_sökväg": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx.locked", i), "component": "filserver"})
	}
	rec("ec-idp", "INFO", "inloggad med lösenord", map[string]any{"användare": "david", "app": "valv", "component": "idp"})
	rec("ec-ldap", "INFO", "lagd till i grupp", map[string]any{"grupp": "admins", "uid": "bertil", "av": "dirigent", "component": "ldap"})
	rec("ec-ldap", "INFO", "lagd till i grupp", map[string]any{"grupp": "ekonomi", "uid": "cecilia", "av": "dirigent", "component": "ldap"})
	rec("ec-valv", "WARN", "valvet nekade åtkomst", map[string]any{"klient": "vpn", "sökväg": "tjanster/ldap/idp", "skriv": false, "component": "vault"})
	rec("ec-valv", "WARN", "tjänstelösenord visat", map[string]any{"användare": "bertil", "post": "tjanster/windows-administrator", "component": "vault"})
	rec("ec-vpn", "INFO", "VPN-enhet skapad", map[string]any{"användare": "anna", "enhet": "Annas laptop", "adress": "10.99.0.2", "component": "vpn"})
	rec("ec-idp", "ERROR", "passkeyns räknare gick bakåt, möjlig kopia", map[string]any{"användare": "erik", "component": "idp"})
	rec("ec-ldap", "WARN", "misslyckad inloggning för tjänstekonto", map[string]any{"namn": "uid=idp,ou=services,dc=exempel,dc=se", "component": "ldap"})
	rec("vardagent", "ERROR", "backup misslyckades", map[string]any{"arbetslast": "ldap", "fel": "lagret saknas", "component": "vardagent"})
	rec("vardagent", "INFO", "backup klar", map[string]any{"arbetslast": "idp", "filer_andrade": 4, "byte": 1024, "component": "vardagent"})
	rec("dirigent", "ERROR", "ingen lyckad backup", map[string]any{"arbetslast": "valv", "värd": "vard1", "senast": "aldrig", "component": "dirigent"})
	rec("dirigent", "ERROR", "ingen lyckad backup", map[string]any{"arbetslast": "vpn", "värd": "vard1", "senast": "aldrig", "component": "dirigent"})
	rec("dirigent", "ERROR", "ovanligt många ändrade filer i backup", map[string]any{"arbetslast": "filserver", "värd": "vard1", "filer_andrade": 40000, "normalt": 300, "component": "dirigent"})
	rec("dirigent", "WARN", "samma backupdisk har suttit i länge", map[string]any{"disk": "EC-BACKUP-1", "dagar": 15, "component": "dirigent"})
	rec("ec-backuplager", "ERROR", "nekad radering av backup", map[string]any{"klient": "vard1", "sökväg": "/data/keys/abc", "component": "backuplager"})
	rec("ec-backuplager", "WARN", "ingen backupdisk", map[string]any{"component": "backuplager"})
	rec("ec-backuplager", "INFO", "backupdisk isatt", map[string]any{"disk": "EC-BACKUP-2", "component": "backuplager"})
	rec("dirigent", "WARN", "ingen säkerhetsuppdatering", map[string]any{"värd": "vard2", "senast": "2026-12-15 04:12", "component": "dirigent"})
	rec("dirigent", "ERROR", "omstart misslyckades", map[string]any{"värd": "router", "fel": "värden svarade inte inom 15m0s efter omstarten", "component": "dirigent"})
	rec("dirigent", "ERROR", "uppdatering misslyckades", map[string]any{"värd": "router", "arbetslast": "chatt", "fel": "tjänsten kör inte: exited", "component": "dirigent"})
	rec("dirigent", "INFO", "miljön ändrad på git-servern", map[string]any{"av": "eva", "commit": "abcdef012345", "ändring": "Lägg till bo", "component": "dirigent"})
	rec("dirigent", "ERROR", "ändringen i GUI:t krockade med en ändring på git-servern", map[string]any{"commit": "abcdef012345", "ändring": "x", "av": "anna", "component": "dirigent"})
	rec("dirigent", "WARN", "avvikelse", map[string]any{"kontroll": "brandväggen", "id": "brandvaggen/router", "beskrivning": "Brandväggen på router har ändrats förbi dirigenten", "component": "dirigent"})
	rec("dirigent", "ERROR", "avstämningen misslyckades", map[string]any{"commit": "0123456789ab", "fel": "foretag.doman kan inte ändras", "component": "dirigent"})
	rec("dirigent", "ERROR", "foretaget.yaml på USB-minnet kunde inte läsas in", map[string]any{"fel": "ogiltig fil", "component": "dirigent"})
	for range 3 {
		rec("ec-backuplager", "WARN", "nekad klient", map[string]any{"från": "10.20.0.66:4444", "component": "backuplager"})
	}
	// socd behöver en stund för att starta.
	for i := 0; ; i++ {
		err := exp.Flush(context.Background())
		if err == nil {
			break
		}
		if i == 100 {
			t.Fatalf("%v\n%s", err, out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	want := []string{
		"Många misslyckade inloggningar för anna",
		"Många fel inloggningskoder till dirigenten",
		"SSH-bruteforce mot vm från 203.0.113.9",
		"bertil har blivit administratör",
		"Valvet nekade vpn åtkomst till tjanster/ldap/idp",
		"bertil visade tjänstelösenordet tjanster/windows-administrator",
		`anna lade till VPN-enheten "Annas laptop"`,
		"Passkey för erik kan vara kopierad",
		"Fel lösenord för tjänstekontot uid=idp,ou=services,dc=exempel,dc=se",
		"Många misslyckade inloggningar på filservern för frida",
		"hanna döper om eller tar bort väldigt många filer på filservern",
		"Backupen av ldap på vm misslyckades",
		"Ingen lyckad backup av valv på vard1 det senaste dygnet",
		"Ingen lyckad backup av vpn på vard1 det senaste dygnet",
		"Backupen av filserver har ovanligt många ändrade filer",
		"Backupdisken EC-BACKUP-1 har inte bytts på över två veckor",
		"Någon försökte radera eller skriva över backup",
		"Ingen backupdisk sitter i backupvärden",
		"Backupdisken EC-BACKUP-2 sattes i",
		"Backuplagret nekade en okänd klient",
		"vard2 har inte fått säkerhetsuppdateringar på tre dygn",
		"Omstarten av router i underhållsfönstret misslyckades",
		"Uppdateringen av chatt på router misslyckades",
		"Avstämningen mot foretaget.yaml (0123456789ab) misslyckades",
		"eva ändrade miljön på git-servern (abcdef012345)",
		"En ändring i dirigentens GUI krockade med en ändring på git-servern",
		"Avvikelse från foretaget.yaml: brandvaggen/router",
		"foretaget.yaml på USB-minnet kunde inte läsas in",
	}
	var alerts string
	deadline := time.Now().Add(15 * time.Second)
	for {
		o, _ := exec.Command(bin, "alerts", "-data", data, "-status", "all", "-since", "1h").CombinedOutput()
		alerts = string(o)
		missing := 0
		for _, w := range want {
			if !strings.Contains(alerts, w) {
				missing++
			}
		}
		if missing == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("larm saknas:\n%s\nsocd:\n%s", alerts, out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, bad := range []string{"cecilia", "david", "gustav", "Lösenordsspray", "idp på", "Backupen av idp"} {
		if strings.Contains(alerts, bad) {
			t.Errorf("larm som inte borde komma (%s):\n%s", bad, alerts)
		}
	}
	t.Log("\n" + alerts)
}
