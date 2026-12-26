package fileserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
			{User: ldap.User{UID: "cia", UIDNumber: 10003}}, // no password yet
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
		t.Errorf("users: %v", uids)
	}
	if strings.Join(shares, ",") != "admins,ekonomi" {
		t.Errorf("utdelningar: %v", shares)
	}
	if w.Skipped["root"] == "" || w.Skipped["hem"] == "" {
		t.Errorf("did not skip reserved names: %v", w.Skipped)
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
		t.Error("old directory accounts should be rewritten, not kept")
	}
	if !strings.Contains(pw, "nobody:x:65534") || !strings.Contains(pw, "anna:x:10001:10000:Anna Ek:/data/utdelningar/hem/anna:/usr/sbin/nologin\n") ||
		!strings.Contains(pw, "bo:x:10002:10000:Bo  Berg:") {
		t.Errorf("passwd:\n%s", pw)
	}

	// users exists in the system and becomes no share; personal is written by
	// the file server itself (newServer removes it from the system's lines).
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
		t.Errorf("missing hash: %v", missing)
	}

	conf := string(smbConf(Config{IP: "10.20.0.16", Workgroup: "EXEMPEL", NetBIOSName: "FILER"}, l, w.Shares))
	for _, s := range []string{
		"interfaces = 10.20.0.16 127.0.0.1",
		"passdb backend = smbpasswd:/data/samba/smbpasswd",
		"server role = standalone server",
		"[gemensam]\ncomment = Shared files for everyone\npath = /data/utdelningar/gemensam\nvalid users = @personal",
		"path = /data/utdelningar/hem/%U\nvalid users = %U",
		"[ekonomi]\ncomment = Files for the group ekonomi\npath = /data/utdelningar/ekonomi\nvalid users = @ekonomi\nforce group = ekonomi",
		"full_audit:prefix = %u|%I|%S",
	} {
		if !strings.Contains(conf, s) {
			t.Errorf("smb.conf lacks %q:\n%s", s, conf)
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
			t.Errorf("the directory %s: %v", d, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(l.shares(), "ekonomi")); fi == nil || fi.Mode()&os.ModeSetgid == 0 || fi.Mode().Perm() != 0o770 {
		t.Errorf("permissions on ekonomi: %v", fi.Mode())
	}
	if fi, _ := os.Stat(l.smbpasswd()); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Error("smbpasswd should only be readable by root")
	}
	gr, _ := os.ReadFile(filepath.Join(l.Etc, "group"))
	if strings.Count(string(gr), "personal:") != 1 {
		t.Errorf("personal should exist once:\n%s", gr)
	}
	if reloads != 0 {
		t.Error("smbd has not started and should not reload")
	}

	// New group: the configuration is rewritten and smbd reloads it.
	s.started = true
	data.Groups = append(data.Groups, ldap.Group{CN: "salj", GIDNumber: 20010, Members: []string{"anna"}})
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 || !strings.Contains(logs.String(), "share created") {
		t.Errorf("reloads %d, log:\n%s", reloads, logs.String())
	}
	// Unchanged: no reload.
	if err := s.syncOnce(ctx, fetch); err != nil || reloads != 1 {
		t.Errorf("unnecessary reload: %d %v", reloads, err)
	}
	// Removed group: the share disappears but the files remain.
	data.Groups = data.Groups[:len(data.Groups)-1]
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(l.shares(), "salj")); err != nil || !strings.Contains(logs.String(), "the files remain") {
		t.Errorf("removed group: %v", err)
	}
	if strings.Count(logs.String(), "cannot sign in to the file server") != 1 {
		t.Errorf("a missing hash should be logged once:\n%s", logs.String())
	}

	// Restart without the directory: the latest sync is used.
	if err := os.WriteFile(filepath.Join(l.Etc, "passwd"), []byte(sysPasswd), 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := newServer(s.cfg, l, log)
	if err != nil {
		t.Fatal(err)
	}
	down := errors.New("the directory does not answer")
	err = s2.syncOnce(ctx, func(context.Context) (ldap.SyncData, error) { return ldap.SyncData{}, down })
	if !errors.Is(err, down) {
		t.Fatalf("error: %v", err)
	}
	if pw, _ := os.ReadFile(filepath.Join(l.Etc, "passwd")); !strings.Contains(string(pw), "anna:x:10001") {
		t.Errorf("the accounts from the previous sync are missing:\n%s", pw)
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
		`"msg":"failed sign-in","uid":"anna","client":"10.20.0.100","domain":"AD","computer":"PC-1","method":"NTLMv2","reason":"NT_STATUS_WRONG_PASSWORD"`,
		`"level":"INFO","msg":"sign-in","uid":"anna"`,
		`"level":"WARN","msg":"denied access to share","uid":"bo"`,
		`"msg":"file deleted","uid":"anna","client":"10.20.0.100","share":"ekonomi","path":"/data/utdelningar/ekonomi/a.xlsx"`,
		`"new_path":"/data/utdelningar/ekonomi/a.xlsx.locked"`,
		`"level":"DEBUG","msg":"smbd version 4.19.5-Ubuntu started."`,
		`"level":"WARN","msg":"denied access to share","uid":"dag","share":"ekonomi"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	if strings.Contains(out, "IPC") {
		t.Errorf("IPC$ should not be logged:\n%s", out)
	}
	if strings.Count(out, `"msg":"sign-in"`) != 1 {
		t.Errorf("anonymous calls should not be logged as sign-ins:\n%s", out)
	}
}

// A new user and a new group with the names of earlier ones start with empty
// directories, and the earlier files are set aside.
func TestReusedNames(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to change owner; TestRealSamba covers it in CI")
	}
	l := Layout{Data: t.TempDir(), Etc: t.TempDir()}
	for f, b := range map[string]string{"passwd": sysPasswd, "group": sysGroup} {
		if err := os.WriteFile(filepath.Join(l.Etc, f), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, err := newServer(Config{IP: "10.20.0.16", Workgroup: "X", NetBIOSName: "FILER"}, l, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	data := testData()
	write := func(dir, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(l.shares(), dir, "a.txt"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := func(dir string) {
		t.Helper()
		if files, err := os.ReadDir(filepath.Join(l.shares(), dir)); err != nil || len(files) != 0 {
			t.Errorf("%s should be empty: %v %v", dir, files, err)
		}
	}
	has := func(path, text string) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(path, "a.txt")); err != nil || string(b) != text {
			t.Errorf("%s: %q %v", path, b, err)
		}
	}
	if err := s.apply(data); err != nil {
		t.Fatal(err)
	}
	write("hem/anna", "first")
	write("ekonomi", "first")
	if err := s.apply(data); err != nil { // the same owners: nothing moves
		t.Fatal(err)
	}
	has(filepath.Join(l.shares(), "ekonomi"), "first")

	data.Users[0].UIDNumber, data.Groups[0].GIDNumber = 10009, 20009
	if err := s.apply(data); err != nil {
		t.Fatal(err)
	}
	empty("hem/anna")
	empty("ekonomi")
	has(filepath.Join(l.previous(), "hem", "anna-10001"), "first")
	has(filepath.Join(l.previous(), "ekonomi-20001"), "first")

	// If the earlier files cannot be set aside, the new group does not get them.
	write("ekonomi", "second")
	if err := os.Mkdir(filepath.Join(l.previous(), "ekonomi-20009"), 0o700); err != nil {
		t.Fatal(err)
	}
	data.Groups[0].GIDNumber = 20010
	if err := s.apply(data); err == nil {
		t.Error("a failed move should give an error")
	}
	has(filepath.Join(l.shares(), "ekonomi"), "second")
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(l.shares(), "ekonomi"), &st); err != nil || st.Gid != 20009 {
		t.Errorf("the directory changed owner to %d: %v", st.Gid, err)
	}
}
