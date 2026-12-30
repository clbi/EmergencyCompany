//go:build fileserverintegration

// The integration test runs real smbd and smbclient as root and rewrites
// /etc/passwd and /etc/group. Only run it in a container, for example
// the Samba image (see .github/workflows/samba-image.yml):
//
//	go test -c -tags fileserverintegration -o fileserver.test ./internal/services/fileserver
//	docker run --rm -v $PWD/fileserver.test:/t:ro ghcr.io/clbi/emergencycompany/samba /t -test.v
package fileserver

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// syncBuffer is a log that several goroutines can write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestRealSamba(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, f := range []string{"passwd", "group"} {
		orig, err := os.ReadFile("/etc/" + f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile("/etc/"+f, orig, 0o644) })
	}
	l := Layout{Data: t.TempDir(), Etc: "/etc"}
	if err := os.Chmod(filepath.Dir(l.Data), 0o755); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := Config{IP: "127.0.0.1", Directory: "-", Workgroup: "EXEMPEL", NetBIOSName: "FILER"}
	s, err := newServer(cfg, l, log)
	if err != nil {
		t.Fatal(err)
	}
	data := ldap.SyncData{
		Users: []ldap.SyncUser{
			{User: ldap.User{UID: "anna", UIDNumber: 10001, NTHash: ldap.NTHash("Anna-lösen-1")}},
			{User: ldap.User{UID: "bo", UIDNumber: 10002, NTHash: ldap.NTHash("Bo-lösen-123"), Disabled: true}},
			{User: ldap.User{UID: "dag", UIDNumber: 10003, NTHash: ldap.NTHash("Dag-lösen-123")}},
		},
		Groups: []ldap.Group{{CN: "ekonomi", GIDNumber: 20001, Members: []string{"anna", "bo"}}},
	}
	fetch := func(context.Context) (ldap.SyncData, error) { return data, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	s.started = true
	smbd := make(chan error, 1)
	go func() { smbd <- runSmbd(ctx, l.conf(), log) }()
	t.Cleanup(func() {
		cancel()
		<-smbd
	})

	smb := func(user, pass, share, cmds string) (string, error) {
		cmd := exec.Command("smbclient", "//127.0.0.1/"+share, "-U", user+"%"+pass, "-m", "SMB3", "-c", cmds)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// Wait for smbd to answer.
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := smb("anna", "Anna-lösen-1", "gemensam", "ls"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			out, _ := smb("anna", "Anna-lösen-1", "gemensam", "ls")
			t.Fatalf("smbd does not answer: %s\n%s", out, logs.String())
		}
		time.Sleep(300 * time.Millisecond)
	}

	src := filepath.Join(t.TempDir(), "rapport.txt")
	if err := os.WriteFile(src, []byte("hej"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok := func(user, pass, share, cmds string) {
		t.Helper()
		if out, err := smb(user, pass, share, cmds); err != nil {
			t.Fatalf("%s on %s: %v\n%s", user, share, err, out)
		}
	}
	denied := func(user, pass, share, why string) {
		t.Helper()
		if out, err := smb(user, pass, share, "ls"); err == nil {
			t.Fatalf("%s got at %s (%s):\n%s", user, share, why, out)
		}
	}

	// Sign-in with the domain name from Samba AD also works, since a
	// standalone server ignores the domain (ADR 0013).
	ok(`AD\anna`, "Anna-lösen-1", "ekonomi", "put "+src+" rapport.txt; rename rapport.txt rapport.gammal; del rapport.gammal; mkdir budget; put "+src+" budget/a.txt")
	ok("anna", "Anna-lösen-1", "hem", "put "+src+" mitt.txt")
	ok("dag", "Dag-lösen-123", "gemensam", "put "+src+" delat.txt")
	ok("dag", "Dag-lösen-123", "hem", "ls")
	denied("dag", "Dag-lösen-123", "ekonomi", "not in the group")
	denied("bo", "Bo-lösen-123", "gemensam", "disabled")
	denied("anna", "wrong-password", "gemensam", "wrong password")

	if _, err := os.Stat(filepath.Join(l.shares(), "hem", "anna", "mitt.txt")); err != nil {
		t.Errorf("the file did not end up in anna's home directory: %v", err)
	}
	gid := groupOf(t, filepath.Join(l.shares(), "ekonomi", "budget", "a.txt"))
	if gid != 20001 {
		t.Errorf("files in ekonomi should be owned by the group ekonomi, got %d", gid)
	}

	// A new group and a new password from the directory apply without a restart.
	data.Groups = append(data.Groups, ldap.Group{CN: "salj", GIDNumber: 20002, Members: []string{"dag"}})
	data.Users[2].NTHash = ldap.NTHash("Nytt-lösen-456")
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	ok("dag", "Nytt-lösen-456", "salj", "put "+src+" offert.txt")
	denied("dag", "Dag-lösen-123", "gemensam", "old password")

	// anna leaves and somebody else gets the username. The directory gives the
	// new account another number (ADR 0043). The new anna gets an empty home
	// directory, and the files of the one who left remain.
	ok("anna", "Anna-lösen-1", "hem", "mkdir privat; put "+src+" privat/lon.txt")
	data.Users[0] = ldap.SyncUser{User: ldap.User{UID: "anna", UIDNumber: 10004, NTHash: ldap.NTHash("Nya-annas-lösen")}}
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	denied("anna", "Anna-lösen-1", "hem", "the password of the one who left")
	if out, err := smb("anna", "Nya-annas-lösen", "hem", "ls"); err != nil || strings.Contains(out, "mitt.txt") || strings.Contains(out, "privat") {
		t.Errorf("the new anna sees the files of the one who left: %v\n%s", err, out)
	}
	if out, err := smb("anna", "Nya-annas-lösen", "hem", `ls ..\..\..\previous\hem\anna-10001\*`); err == nil {
		t.Errorf("the new anna reaches the earlier directory by its path:\n%s", out)
	}
	ok("anna", "Nya-annas-lösen", "hem", "put "+src+" nytt.txt")
	for _, f := range []string{"mitt.txt", "privat/lon.txt"} {
		if _, err := os.Stat(filepath.Join(l.previous(), "hem", "anna-10001", f)); err != nil {
			t.Errorf("the files of the one who left should remain: %v", err)
		}
	}

	// The same for a group that is removed and a new one with the same name.
	data.Groups[0] = ldap.Group{CN: "ekonomi", GIDNumber: 20003, Members: []string{"anna", "dag"}}
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	if out, err := smb("anna", "Nya-annas-lösen", "ekonomi", "ls"); err != nil || strings.Contains(out, "budget") {
		t.Errorf("the new group sees the files of the earlier one: %v\n%s", err, out)
	}
	ok("anna", "Nya-annas-lösen", "ekonomi", "put "+src+" ny.txt")
	ok("dag", "Nytt-lösen-456", "ekonomi", "get ny.txt -")
	if _, err := os.Stat(filepath.Join(l.previous(), "ekonomi-20001", "budget", "a.txt")); err != nil {
		t.Errorf("the files of the earlier group should remain: %v", err)
	}

	time.Sleep(500 * time.Millisecond)
	out := logs.String()
	for _, want := range []string{
		`"msg":"sign-in","uid":"anna","client":"127.0.0.1","domain":"AD"`,
		`"msg":"failed sign-in","uid":"anna"`,
		`"msg":"failed sign-in","uid":"bo"`,
		`"msg":"file deleted","uid":"anna","client":"127.0.0.1","share":"ekonomi"`,
		`"msg":"file renamed","uid":"anna"`,
		`"msg":"folder created","uid":"anna"`,
		`"msg":"share created","share":"salj"`,
		`"msg":"denied access to share","uid":"dag","share":"ekonomi"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

func groupOf(t *testing.T, path string) uint32 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Gid
}
