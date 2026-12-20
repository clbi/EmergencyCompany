package backuplager

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// resticBin är restic för testerna: EC_RESTIC_BIN eller restic i PATH.
func resticBin(t *testing.T) string {
	if p := os.Getenv("EC_RESTIC_BIN"); p != "" {
		return p
	}
	p, err := exec.LookPath("restic")
	if err != nil {
		t.Skip("restic saknas (sätt EC_RESTIC_BIN)")
	}
	return p
}

func run(t *testing.T, bin, pw string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"--no-cache"}, args...)...)
	cmd.Env = append(os.Environ(), "RESTIC_PASSWORD_FILE="+pw)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restic %v: %v\n%s", args, err, out)
	}
	return out
}

func TestMaintainAndCloud(t *testing.T) {
	bin := resticBin(t)
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk")
	if err := os.MkdirAll(disk, 0o755); err != nil {
		t.Fatal(err)
	}
	insertDisk(t, disk, "EC-BACKUP-1")
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("hemligt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(disk, RepoName)
	run(t, bin, pw, "-r", repo, "init")
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	// Tre backuper samma dag: rensningen behåller den senaste och den
	// äldsta (restic behåller alltid den äldsta i varje intervall).
	for i := range 3 {
		if err := os.WriteFile(filepath.Join(data, "katalog.json"), []byte(strings.Repeat("x", i+1)), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, bin, pw, "-r", repo, "backup", "--tag", "arbetslast:ldap", "--host", "vard1", data)
	}

	var lb bytes.Buffer
	l, err := New(disk, []string{"vard1"}, slog.New(slog.NewTextHandler(&lb, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cloud := filepath.Join(dir, "moln")
	u := &Underhall{Restic: bin, Repo: repo, Password: pw, Tmp: dir, ProveWorkload: "ldap",
		Cloud: &Cloud{Repo: cloud, Bucket: "hink"}}
	ctx := context.Background()
	l.Maintain(ctx, u)
	st := l.Status()
	if st.Prune == nil || !st.Prune.OK || st.RestoreTest == nil || !st.RestoreTest.OK {
		t.Fatalf("underhåll: %+v %+v\n%s", st.Prune, st.RestoreTest, lb.String())
	}
	var snaps []json.RawMessage
	if err := json.Unmarshal(run(t, bin, pw, "-r", repo, "snapshots", "--json"), &snaps); err != nil || len(snaps) != 2 {
		t.Fatalf("efter rensning: %d ögonblicksbilder (%v)", len(snaps), err)
	}
	for _, s := range []string{"rensning klar", "återställningsprov klart"} {
		if !strings.Contains(lb.String(), s) {
			t.Fatalf("%q loggades inte:\n%s", s, lb.String())
		}
	}

	l.CopyToCloud(ctx, u)
	if st := l.Status(); st.Cloud == nil || !st.Cloud.OK {
		t.Fatalf("molnkopia: %+v\n%s", st.Cloud, lb.String())
	}
	if err := json.Unmarshal(run(t, bin, pw, "-r", cloud, "snapshots", "--json"), &snaps); err != nil || len(snaps) != 2 {
		t.Fatalf("i molnet: %d ögonblicksbilder (%v)", len(snaps), err)
	}
	// En andra kopiering lägger inte till något.
	l.CopyToCloud(ctx, u)
	if err := json.Unmarshal(run(t, bin, pw, "-r", cloud, "snapshots", "--json"), &snaps); err != nil || len(snaps) != 2 {
		t.Fatalf("i molnet efter andra kopian: %d", len(snaps))
	}
	if st := l.Status(); st.Size == 0 || st.Free == 0 {
		t.Fatalf("storlek: %+v", st)
	}
}

func TestProveFailsWithoutBackup(t *testing.T) {
	bin := resticBin(t)
	dir := t.TempDir()
	insertDisk(t, dir, "EC-BACKUP-1")
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(pw, []byte("hemligt\n"), 0o600)
	repo := filepath.Join(dir, RepoName)
	run(t, bin, pw, "-r", repo, "init")
	var lb bytes.Buffer
	l, _ := New(dir, nil, slog.New(slog.NewTextHandler(&lb, nil)))
	l.Maintain(context.Background(), &Underhall{Restic: bin, Repo: repo, Password: pw, Tmp: t.TempDir(), ProveWorkload: "ldap"})
	if st := l.Status(); st.RestoreTest == nil || st.RestoreTest.OK {
		t.Fatalf("provet borde misslyckas: %+v", st.RestoreTest)
	}
	if !strings.Contains(lb.String(), "återställningsprov misslyckades") {
		t.Fatal(lb.String())
	}
}

func TestMaintainWithoutDisk(t *testing.T) {
	var lb bytes.Buffer
	l, _ := New(t.TempDir(), nil, slog.New(slog.NewTextHandler(&lb, nil)))
	l.Maintain(context.Background(), &Underhall{})
	if st := l.Status(); st.Prune == nil || st.Prune.OK {
		t.Fatalf("%+v", st.Prune)
	}
}

func TestNextAt(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, loc) // söndag
	if got := nextAt(now, 5, 0, 0, false); !got.Equal(time.Date(2026, 12, 20, 5, 0, 0, 0, loc)) {
		t.Fatal(got)
	}
	if got := nextAt(now, 3, 0, time.Sunday, true); !got.Equal(time.Date(2026, 12, 27, 3, 0, 0, 0, loc)) {
		t.Fatal(got)
	}
	if got := nextAt(now.Add(-2*time.Hour), 3, 0, time.Sunday, true); !got.Equal(time.Date(2026, 12, 20, 3, 0, 0, 0, loc)) {
		t.Fatal(got)
	}
}
