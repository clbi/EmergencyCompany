//go:build filserverintegration

// Integrationstestet kör riktig smbd och smbclient som root och skriver om
// /etc/passwd och /etc/group. Kör det bara i en container, till exempel
// Samba-avbilden (se .github/workflows/samba-image.yml):
//
//	go test -c -tags filserverintegration -o filserver.test ./internal/services/filserver
//	docker run --rm -v $PWD/filserver.test:/t:ro ghcr.io/clbi/emergencycompany/samba /t -test.v
package filserver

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

// syncBuffer är en logg som flera gorutiner kan skriva till.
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
		t.Skip("kräver root")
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
	cfg := Config{IP: "127.0.0.1", Katalog: "-", Workgroup: "EXEMPEL", NetBIOSName: "FILER"}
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
	// Vänta på att smbd svarar.
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := smb("anna", "Anna-lösen-1", "gemensam", "ls"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			out, _ := smb("anna", "Anna-lösen-1", "gemensam", "ls")
			t.Fatalf("smbd svarar inte: %s\n%s", out, logs.String())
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
			t.Fatalf("%s på %s: %v\n%s", user, share, err, out)
		}
	}
	denied := func(user, pass, share, why string) {
		t.Helper()
		if out, err := smb(user, pass, share, "ls"); err == nil {
			t.Fatalf("%s kom åt %s (%s):\n%s", user, share, why, out)
		}
	}

	// Inloggning med domännamnet från Samba AD fungerar också, eftersom en
	// fristående server bortser från domänen (ADR 0013).
	ok(`AD\anna`, "Anna-lösen-1", "ekonomi", "put "+src+" rapport.txt; rename rapport.txt rapport.gammal; del rapport.gammal; mkdir budget; put "+src+" budget/a.txt")
	ok("anna", "Anna-lösen-1", "hem", "put "+src+" mitt.txt")
	ok("dag", "Dag-lösen-123", "gemensam", "put "+src+" delat.txt")
	ok("dag", "Dag-lösen-123", "hem", "ls")
	denied("dag", "Dag-lösen-123", "ekonomi", "inte med i gruppen")
	denied("bo", "Bo-lösen-123", "gemensam", "avstängd")
	denied("anna", "fel-lösenord", "gemensam", "fel lösenord")

	if _, err := os.Stat(filepath.Join(l.shares(), "hem", "anna", "mitt.txt")); err != nil {
		t.Errorf("filen hamnade inte i annas hemkatalog: %v", err)
	}
	gid := groupOf(t, filepath.Join(l.shares(), "ekonomi", "budget", "a.txt"))
	if gid != 20001 {
		t.Errorf("filer i ekonomi ska ägas av gruppen ekonomi, fick %d", gid)
	}

	// Ny grupp och nytt lösenord från katalogen gäller utan omstart.
	data.Groups = append(data.Groups, ldap.Group{CN: "salj", GIDNumber: 20002, Members: []string{"dag"}})
	data.Users[2].NTHash = ldap.NTHash("Nytt-lösen-456")
	if err := s.syncOnce(ctx, fetch); err != nil {
		t.Fatal(err)
	}
	ok("dag", "Nytt-lösen-456", "salj", "put "+src+" offert.txt")
	denied("dag", "Dag-lösen-123", "gemensam", "gammalt lösenord")

	time.Sleep(500 * time.Millisecond)
	out := logs.String()
	for _, want := range []string{
		`"msg":"inloggning","uid":"anna","klient":"127.0.0.1","domän":"AD"`,
		`"msg":"misslyckad inloggning","uid":"anna"`,
		`"msg":"misslyckad inloggning","uid":"bo"`,
		`"msg":"fil borttagen","uid":"anna","klient":"127.0.0.1","utdelning":"ekonomi"`,
		`"msg":"fil omdöpt","uid":"anna"`,
		`"msg":"mapp skapad","uid":"anna"`,
		`"msg":"utdelning skapad","utdelning":"salj"`,
		`"msg":"nekad åtkomst till utdelning","uid":"dag","utdelning":"ekonomi"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("loggen saknar %s", want)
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
