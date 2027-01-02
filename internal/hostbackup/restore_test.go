package hostbackup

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
			t.Skip("restic is needed")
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
	write("fileserver", "utdelningar/ekonomi/Avtal/hyra.pdf", "hyra")
	write("fileserver", "utdelningar/ekonomi/budget.xlsx", "budget")
	write("sambaad", "samba/private/sam.ldb", "the domain")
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
	b.Runtime = fakeRuntime{"ldap": agentapi.Running, "fileserver": agentapi.Running, "sambaad": agentapi.Running}
	req.Workloads = []agentapi.BackupWorkload{{Name: "ldap"}, {Name: "fileserver"}, {Name: "sambaad"}}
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
	write("fileserver", "utdelningar/ekonomi/Avtal/hyra.pdf", "KRYPTERAT")

	// A folder on the file server is read back next to it, without overwriting.
	ctx := context.Background()
	res, err := b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "fileserver", Snapshot: snap["fileserver"], Path: "utdelningar/ekonomi/Avtal"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Target, filepath.Join(b.DataRoot, "fileserver", "data", "utdelningar", "ekonomi", "restored-")) {
		t.Fatalf("target: %s", res.Target)
	}
	if c, _ := os.ReadFile(filepath.Join(res.Target, "hyra.pdf")); string(c) != "hyra" {
		t.Fatalf("restored file: %q", c)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "fileserver/data/utdelningar/ekonomi/Avtal/hyra.pdf")); string(c) != "KRYPTERAT" {
		t.Fatal("the original was overwritten")
	}
	if filepath.Base(res.Target) != "Avtal" {
		t.Fatalf("target: %s", res.Target)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(res.Target), "budget.xlsx")); err == nil {
		t.Fatal("more than the folder was restored")
	}

	// The whole directory: stopped, set aside and started again.
	res, err = b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "ldap", Snapshot: snap["ldap"]})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "ldap/data/katalog.db")); string(c) != "anna,bertil" {
		t.Fatalf("the directory: %q", c)
	}
	if c, _ := os.ReadFile(filepath.Join(res.Previous, "katalog.db")); string(c) != "KRYPTERAT" {
		t.Fatalf("the earlier data was not saved: %q", c)
	}
	pl, _ := os.ReadFile(podLog)
	if !strings.Contains(string(pl), "stop ec-ldap") || !strings.Contains(string(pl), "start ec-ldap") {
		t.Fatalf("podman:\n%s", pl)
	}

	// A workload that does not exist yet (the whole company is restored).
	b.Runtime = fakeRuntime{"fileserver": agentapi.Running}
	_ = os.RemoveAll(filepath.Join(b.DataRoot, "ldap"))
	_ = os.Truncate(podLog, 0)
	res, err = b.Restore(ctx, agentapi.RestoreRequest{BackupRequest: req, Workload: "ldap", Snapshot: snap["ldap"]})
	if err != nil || res.Previous != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if c, _ := os.ReadFile(filepath.Join(b.DataRoot, "ldap/data/katalog.db")); string(c) != "anna,bertil" {
		t.Fatalf("the directory: %q", c)
	}
	if pl, _ := os.ReadFile(podLog); strings.Contains(string(pl), "ec-ldap") {
		t.Fatalf("podman was called for a workload that does not exist:\n%s", pl)
	}

	// Wrong workload, unknown folder and ".." are refused.
	for _, r := range []agentapi.RestoreRequest{
		{BackupRequest: req, Workload: "ldap", Snapshot: snap["fileserver"]},
		{BackupRequest: req, Workload: "fileserver", Snapshot: snap["fileserver"], Path: "utdelningar/does-not-exist"},
		{BackupRequest: req, Workload: "fileserver", Snapshot: snap["fileserver"], Path: "../../etc"},
		{BackupRequest: req, Workload: "sambaad", Snapshot: snap["fileserver"]},
		{BackupRequest: req, Workload: "sambaad", Snapshot: snap["sambaad"], Path: "samba"},
		{BackupRequest: req, Workload: "ldap", Snapshot: "latest; rm -rf /"},
	} {
		if _, err := b.Restore(ctx, r); err == nil {
			b, _ := json.Marshal(r)
			t.Errorf("accepted: %s", b)
		}
	}

	// Samba AD: the domain is set aside and the backup is put where the service reads
	// it back. The shares are not touched.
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
	if c, _ := os.ReadFile(filepath.Join(res.Previous, "private", "sam.ldb")); string(c) != "the domain" {
		t.Fatalf("the domain was not set aside: %q (%s)", c, res.Previous)
	}
	if _, err := os.Stat(filepath.Join(sd, "samba")); !os.IsNotExist(err) {
		t.Fatal("the domain remains and would not be read back")
	}
	if c, _ := os.ReadFile(filepath.Join(sd, "utdelningar", "gemensam", "lista.txt")); string(c) != "lista" {
		t.Fatal("the shares were touched")
	}
	if pl, _ := os.ReadFile(podLog); !strings.Contains(string(pl), "stop ec-sambaad") || !strings.Contains(string(pl), "start ec-sambaad") {
		t.Fatalf("podman:\n%s", pl)
	}
}
