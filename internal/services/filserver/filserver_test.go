package filserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

const (
	sysPasswd = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\ngammal:x:10005:10000::/x:/bin/sh\n"
	sysGroup  = "root:x:0:\nusers:x:100:\npersonal:x:10000:\ngammal:x:20009:\nnogroup:x:65534:\n"
)

func testData() ldap.SyncData {
	return ldap.SyncData{
		Users: []ldap.SyncUser{
			{User: ldap.User{UID: "anna", GivenName: "Anna", Surname: "Ek", UIDNumber: 10001, NTHash: ldap.NTHash("lösenord-123")}},
			{User: ldap.User{UID: "bo", DisplayName: "Bo: Berg", UIDNumber: 10002, NTHash: ldap.NTHash("x-1234567890"), Disabled: true}},
			{User: ldap.User{UID: "cia", UIDNumber: 10003}}, // inget lösenord än
			{User: ldap.User{UID: "root", UIDNumber: 10004}},
		},
		Groups: []ldap.Group{
			{CN: "ekonomi", GIDNumber: 20001, Members: []string{"anna", "okand"}},
			{CN: "admins", GIDNumber: 20002, Members: []string{"bo"}},
			{CN: "hem", GIDNumber: 20003},
			{CN: "users", GIDNumber: 20004},
		},
	}
}

func TestPlan(t *testing.T) {
	_, sys := systemEntries([]byte(sysPasswd))
	_, gsys := systemEntries([]byte(sysGroup))
	for n := range gsys {
		sys[n] = true
	}
	w := plan(testData(), sys)
	var uids, shares []string
	for _, u := range w.Users {
		uids = append(uids, u.UID)
	}
	for _, s := range w.Shares {
		shares = append(shares, s.Name)
	}
	if strings.Join(uids, ",") != "anna,bo,cia" {
		t.Errorf("användare: %v", uids)
	}
	if strings.Join(shares, ",") != "admins,ekonomi" {
		t.Errorf("utdelningar: %v", shares)
	}
	if w.Skipped["root"] == "" || w.Skipped["hem"] == "" {
		t.Errorf("hoppade inte över reserverade namn: %v", w.Skipped)
	}
	if w.Groups[1].CN != "ekonomi" || strings.Join(w.Groups[1].Members, ",") != "anna" {
		t.Errorf("medlemmar: %+v", w.Groups[1])
	}
}

func TestFiles(t *testing.T) {
	l := Layout{Data: "/data", Etc: "/etc"}
	pwSys, names := systemEntries([]byte(sysPasswd))
	grSys, gnames := systemEntries([]byte(sysGroup))
	for n := range gnames {
		names[n] = true
	}
	w := plan(testData(), names)

	pw := string(passwdFile(pwSys, w, l))
	if strings.Contains(pw, "gammal") {
		t.Error("gamla katalogkonton ska skrivas om, inte behållas")
	}
	if !strings.Contains(pw, "nobody:x:65534") || !strings.Contains(pw, "anna:x:10001:10000:Anna Ek:/data/utdelningar/hem/anna:/usr/sbin/nologin\n") ||
		!strings.Contains(pw, "bo:x:10002:10000:Bo  Berg:") {
		t.Errorf("passwd:\n%s", pw)
	}

	// users finns i systemet och blir ingen utdelning; personal skrivs av
	// filservern själv (newServer tar bort den ur systemets rader).
	gr := string(groupFile(grSys, w))
	if !strings.Contains(gr, "ekonomi:x:20001:anna\n") || !strings.Contains(gr, "admins:x:20002:bo\n") || strings.Contains(gr, "gammal") {
		t.Errorf("group:\n%s", gr)
	}

	now := time.Unix(0x65000000, 0)
	smb, missing := smbpasswdFile(w, now)
	want := "anna:10001:" + strings.Repeat("X", 32) + ":" + strings.ToUpper(ldap.NTHash("lösenord-123")) + ":[UX         ]:LCT-65000000:\n"
	if !strings.HasPrefix(string(smb), want) || !strings.Contains(string(smb), ":[UXD        ]:") {
		t.Errorf("smbpasswd:\n%s", smb)
	}
	if strings.Join(missing, ",") != "cia" {
		t.Errorf("saknar hash: %v", missing)
	}

	conf := string(smbConf(Config{IP: "10.20.0.16", Workgroup: "EXEMPEL", NetBIOSName: "FILER"}, l, w.Shares))
	for _, s := range []string{
		"interfaces = 10.20.0.16 127.0.0.1",
		"passdb backend = smbpasswd:/data/samba/smbpasswd",
		"server role = standalone server",
		"[gemensam]\ncomment = Gemensamma filer för alla\npath = /data/utdelningar/gemensam\nvalid users = @personal",
		"path = /data/utdelningar/hem/%U\nvalid users = %U",
		"[ekonomi]\ncomment = Filer för gruppen ekonomi\npath = /data/utdelningar/ekonomi\nvalid users = @ekonomi\nforce group = ekonomi",
		"full_audit:prefix = %u|%I|%S",
	} {
		if !strings.Contains(conf, s) {
			t.Errorf("smb.conf saknar %q:\n%s", s, conf)
		}
	}
}

func TestSyncOnce(t *testing.T) {
	l := Layout{Data: t.TempDir(), Etc: t.TempDir()}
	if err := os.WriteFile(filepath.Join(l.Etc, "passwd"), []byte(sysPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.Etc, "group"), []byte(sysGroup), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	s, err := newServer(Config{IP: "10.20.0.16", Workgroup: "X", NetBIOSName: "FILER"}, l, log)
	if err != nil {
		t.Fatal(err)
	}
	reloads := 0
	s.reload = func(context.Context) error { reloads++; return nil }
	data := testData()
	fetch := func(context.Context) (ldap.SyncData, error) { return data, nil }
	ctx := context.Background()

	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"gemensam", "ekonomi", "admins", "hem/anna", "hem/cia"} {
		if _, err := os.Stat(filepath.Join(l.shares(), d)); err != nil {
			t.Errorf("katalogen %s: %v", d, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(l.shares(), "ekonomi")); fi == nil || fi.Mode()&os.ModeSetgid == 0 || fi.Mode().Perm() != 0o770 {
		t.Errorf("rättigheter på ekonomi: %v", fi.Mode())
	}
	if fi, _ := os.Stat(l.smbpasswd()); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Error("smbpasswd ska bara kunna läsas av root")
	}
	gr, _ := os.ReadFile(filepath.Join(l.Etc, "group"))
	if strings.Count(string(gr), "personal:") != 1 {
		t.Errorf("personal ska finnas en gång:\n%s", gr)
	}
	if reloads != 0 {
		t.Error("smbd har inte startat och ska inte läsa om")
	}

	// Ny grupp: konfigurationen skrivs om och smbd läser om den.
	s.started = true
	data.Groups = append(data.Groups, ldap.Group{CN: "salj", GIDNumber: 20010, Members: []string{"anna"}})
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 || !strings.Contains(logs.String(), "utdelning skapad") {
		t.Errorf("omläsningar %d, logg:\n%s", reloads, logs.String())
	}
	// Oförändrat: ingen omläsning.
	if err := s.syncOnce(ctx, fetch); err != nil || reloads != 1 {
		t.Errorf("onödig omläsning: %d %v", reloads, err)
	}
	// Borttagen grupp: utdelningen försvinner men filerna finns kvar.
	data.Groups = data.Groups[:len(data.Groups)-1]
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(l.shares(), "salj")); err != nil || !strings.Contains(logs.String(), "filerna finns kvar") {
		t.Errorf("borttagen grupp: %v", err)
	}
	if strings.Count(logs.String(), "kan inte logga in på filservern") != 1 {
		t.Errorf("saknad hash ska loggas en gång:\n%s", logs.String())
	}

	// Omstart utan katalog: den senaste synken används.
	if err := os.WriteFile(filepath.Join(l.Etc, "passwd"), []byte(sysPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := newServer(s.cfg, l, log)
	if err != nil {
		t.Fatal(err)
	}
	down := errors.New("katalogen svarar inte")
	err = s2.syncOnce(ctx, func(context.Context) (ldap.SyncData, error) { return ldap.SyncData{}, down })
	if !errors.Is(err, down) {
		t.Fatalf("fel: %v", err)
	}
	if pw, _ := os.ReadFile(filepath.Join(l.Etc, "passwd")); !strings.Contains(string(pw), "anna:x:10001") {
		t.Errorf("kontona från förra synken saknas:\n%s", pw)
	}
}

func TestAuditLine(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for _, l := range []string{
		`{"timestamp": "2026-12-20T19:43:52.692902+0000", "type": "Authentication", "Authentication": {"status": "NT_STATUS_WRONG_PASSWORD", "remoteAddress": "ipv4:10.20.0.100:37752", "clientDomain": "AD", "clientAccount": "Anna", "workstation": "PC-1", "passwordType": "NTLMv2"}}`,
		`{"timestamp": "x", "type": "Authentication", "Authentication": {"status": "NT_STATUS_OK", "remoteAddress": "ipv4:10.20.0.100:1", "clientAccount": "anna"}}`,
		`{"timestamp": "x", "type": "Authentication", "Authentication": {"status": "NT_STATUS_OK", "remoteAddress": "ipv4:10.20.0.100:1", "clientAccount": ""}}`,
		"anna|10.20.0.100|ekonomi|connect|ok|ekonomi",
		"bo|10.20.0.101|ekonomi|connect|fail (NT_STATUS_ACCESS_DENIED)|ekonomi",
		"anna|10.20.0.100|ekonomi|unlinkat|ok|/data/utdelningar/ekonomi/a.xlsx",
		"anna|10.20.0.100|ekonomi|renameat|ok|/data/utdelningar/ekonomi/a.xlsx|/data/utdelningar/ekonomi/a.xlsx.locked",
		"smbd version 4.19.5-Ubuntu started.",
		"anna|10.20.0.100|IPC_|connect|ok|IPC$",
		"  create_connection_session_info: user 'dag' (from session setup) not permitted to access this share (ekonomi)",
	} {
		auditLine(log, l)
	}
	out := buf.String()
	for _, want := range []string{
		`"msg":"misslyckad inloggning","uid":"anna","klient":"10.20.0.100","domän":"AD","dator":"PC-1","metod":"NTLMv2","orsak":"NT_STATUS_WRONG_PASSWORD"`,
		`"level":"INFO","msg":"inloggning","uid":"anna"`,
		`"level":"WARN","msg":"nekad åtkomst till utdelning","uid":"bo"`,
		`"msg":"fil borttagen","uid":"anna","klient":"10.20.0.100","utdelning":"ekonomi","sökväg":"/data/utdelningar/ekonomi/a.xlsx"`,
		`"ny_sökväg":"/data/utdelningar/ekonomi/a.xlsx.locked"`,
		`"level":"DEBUG","msg":"smbd version 4.19.5-Ubuntu started."`,
		`"level":"WARN","msg":"nekad åtkomst till utdelning","uid":"dag","utdelning":"ekonomi"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("saknar %s i\n%s", want, out)
		}
	}
	if strings.Contains(out, "IPC") {
		t.Errorf("IPC$ ska inte loggas:\n%s", out)
	}
	if strings.Count(out, `"msg":"inloggning"`) != 1 {
		t.Errorf("anonyma anrop ska inte loggas som inloggningar:\n%s", out)
	}
}
