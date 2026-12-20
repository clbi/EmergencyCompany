package vardbackup

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestRestore(t *testing.T) {
	resticBin := os.Getenv("EC_RESTIC_BIN")
	if resticBin == "" {
		var err error
		if resticBin, err = exec.LookPath("restic"); err != nil {
			t.Skip("restic behövs")
		}
	}
	tmp := t.TempDir()
	b := &Backup{Restic: resticBin, Hostname: "vard1", DataRoot: filepath.Join(tmp, "workloads"), StateDir: filepath.Join(tmp, "state")}
	req := agentapi.BackupRequest{Repository: filepath.Join(tmp, "forrad"), Password: "tjugofyra ord"}
	env, cleanup, err := b.environment(req)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	init := exec.Command(resticBin, "init")
	init.Env = env
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("restic init: %v\n%s", err, out)
	}
	write := func(name, f, c string) {
		p := filepath.Join(b.DataRoot, name, "data", f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ldap", "katalog.db", "anna,bertil")
	write("filserver", "utdelningar/ekonomi/Avtal/hyra.pdf", "hyra")
	write("filserver", "utdelningar/ekonomi/budget.xlsx", "budget")
	write("sambaad", "samba/private/sam.ldb", "domänen")
	write("sambaad", "utdelningar/gemensam/lista.txt", "lista")
	bin := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(bin, 0o755)
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte(fakePodman), 0o755); err != nil {
		t.Fatal(err)
	}
	podLog := filepath.Join(tmp, "podman.log")
	t.Setenv("FAKE_LOG", podLog)
	t.Setenv("FAKE_DATA", b.DataRoot)
	b.Container = filepath.Join(bin, "podman")
	b.Runtime = fakeRuntime{"ldap": agentapi.Running, "filserver": agentapi.Running, "sambaad": agentapi.Running}
	req.Workloads = []agentapi.BackupWorkload{{Name: "ldap"}, {Name: "filserver"}, {Name: "sambaad"}}
	st, err := b.Run(context.Background(), req)
	if err != nil || st.State != agentapi.BackupDone {
		t.Fatalf("backup: %+v %v", st, err)
	}
	snap := map[string]string{}
	for _, r := range st.Results {
		snap[r.Name] = r.Snapshot
	}

	// Ransomware: filerna krypteras.
	write("ldap", "katalog.db", "KRYPTERAT")
	write("filserver", "utdelningar/ekonomi/Avtal/hyra.pdf", "KRYPTERAT")

	// En mapp på filservern läses tillbaka bredvid, utan att skriva över.
	ctx := context.Background()
	res, err := b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "filserver", Snapshot: snap["filserver"], Path: "utdelningar/ekonomi/Avtal"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Target, filepath.Join(b.DataRoot, "filserver", "data", "utdelningar", "ekonomi", "återställt-")) {
		t.Fatalf("mål: %s", res.Target)
	}
	if c, _ := os.ReadFile(filepath.Join(res.Target, "hyra.pdf")); string(c) != "hyra" {
		t.Fatalf("återställd fil: %q", c)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "filserver/data/utdelningar/ekonomi/Avtal/hyra.pdf")); string(c) != "KRYPTERAT" {
		t.Fatal("originalet skrevs över")
	}
	if filepath.Base(res.Target) != "Avtal" {
		t.Fatalf("mål: %s", res.Target)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(res.Target), "budget.xlsx")); err == nil {
		t.Fatal("mer än mappen återställdes")
	}

	// Hela katalogen: stoppas, sparas undan och startas igen.
	res, err = b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "ldap", Snapshot: snap["ldap"]})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "ldap/data/katalog.db")); string(c) != "anna,bertil" {
		t.Fatalf("katalogen: %q", c)
	}
	if c, _ := os.ReadFile(filepath.Join(res.Previous, "katalog.db")); string(c) != "KRYPTERAT" {
		t.Fatalf("den tidigare datan sparades inte: %q", c)
	}
	pl, _ := os.ReadFile(podLog)
	if !strings.Contains(string(pl), "stop ec-ldap") || !strings.Contains(string(pl), "start ec-ldap") {
		t.Fatalf("podman:\n%s", pl)
	}

	// En arbetslast som inte finns än (hela företaget återställs).
	b.Runtime = fakeRuntime{"filserver": agentapi.Running}
	_ = os.RemoveAll(filepath.Join(b.DataRoot, "ldap"))
	_ = os.Truncate(podLog, 0)
	res, err = b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "ldap", Snapshot: snap["ldap"]})
	if err != nil || res.Previous != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "ldap/data/katalog.db")); string(c) != "anna,bertil" {
		t.Fatalf("katalogen: %q", c)
	}
	if pl, _ := os.ReadFile(podLog); strings.Contains(string(pl), "ec-ldap") {
		t.Fatalf("podman anropades för en arbetslast som inte finns:\n%s", pl)
	}

	// Fel arbetslast, okänd mapp och ".." nekas.
	for _, r := range []agentapi.RestoreRequest{
		{BackupRequest: req, Workload: "ldap", Snapshot: snap["filserver"]},
		{BackupRequest: req, Workload: "filserver", Snapshot: snap["filserver"], Path: "utdelningar/finns-inte"},
		{BackupRequest: req, Workload: "filserver", Snapshot: snap["filserver"], Path: "../../etc"},
		{BackupRequest: req, Workload: "sambaad", Snapshot: snap["filserver"]},
		{BackupRequest: req, Workload: "sambaad", Snapshot: snap["sambaad"], Path: "samba"},
		{BackupRequest: req, Workload: "ldap", Snapshot: "latest; rm -rf /"},
	} {
		if _, err := b.Restore(ctx, r); err == nil {
			b, _ := json.Marshal(r)
			t.Errorf("godtogs: %s", b)
		}
	}

	// Samba AD: domänen sparas undan och backupen läggs där tjänsten läser
	// tillbaka den. Utdelningarna rörs inte.
	b.Runtime = fakeRuntime{"sambaad": agentapi.Running}
	_ = os.Truncate(podLog, 0)
	res, err = b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "sambaad", Snapshot: snap["sambaad"]})
	if err != nil {
		t.Fatal(err)
	}
	sd := filepath.Join(b.DataRoot, "sambaad", "data")
	if c, _ := os.ReadFile(filepath.Join(sd, "aterstall", "samba-backup.tar.bz2")); string(c) != "arkiv\n" {
		t.Fatalf("backupen: %q", c)
	}
	if c, _ := os.ReadFile(filepath.Join(res.Previous, "private", "sam.ldb")); string(c) != "domänen" {
		t.Fatalf("domänen sparades inte undan: %q (%s)", c, res.Previous)
	}
	if _, err := os.Stat(filepath.Join(sd, "samba")); !os.IsNotExist(err) {
		t.Fatal("domänen finns kvar och skulle inte läsas tillbaka")
	}
	if c, _ := os.ReadFile(filepath.Join(sd, "utdelningar", "gemensam", "lista.txt")); string(c) != "lista" {
		t.Fatal("utdelningarna rördes")
	}
	if pl, _ := os.ReadFile(podLog); !strings.Contains(string(pl), "stop ec-sambaad") || !strings.Contains(string(pl), "start ec-sambaad") {
		t.Fatalf("podman:\n%s", pl)
	}
}
