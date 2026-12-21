package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/company"
)

func commitFile(t *testing.T, ms *envStore, yaml string) {
	t.Helper()
	ctx := context.Background()
	head, err := ms.repo.Head(ctx, company.Branch)
	if err != nil {
		head = ""
	}
	if _, err := ms.repo.CommitOnto(ctx, company.Branch, head, []byte(yaml), conductorAuthor, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Client management's policy comes from klienter in foretaget.yaml, and
// client management's default applies without it.
func TestClientPolicyFromFile(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	if p, err := env.clientPolicy(ctx); err != nil || !p.Updates.Automatic || p.Updates.Hour != 3 {
		t.Fatalf("default = %+v, %v", p, err)
	}
	file := `version: 1
foretag: {namn: Contoso AB, doman: contoso.se}
klienter:
  uppdateringar: {automatiska: true, timme: 22, skjutUppKvalitet: 7}
  register:
    - {nyckel: 'SOFTWARE\Policies\Microsoft\Edge', namn: HomepageLocation, typ: string, varde: 'https://intra.contoso.se'}
  program:
    - {namn: firefox.msi, finnsNyckel: 'SOFTWARE\Mozilla\Mozilla Firefox'}
`
	commitFile(t, ms, file)
	p, err := env.clientPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Updates.Hour != 22 || p.Updates.DeferQualityDays != 7 || len(p.Registry) != 1 || p.Registry[0].Type != "string" ||
		len(p.Packages) != 1 || p.Packages[0].DetectKey != `SOFTWARE\Mozilla\Mozilla Firefox` {
		t.Fatalf("policy = %+v", p)
	}
	// What client management would refuse stops the step with the reason.
	commitFile(t, ms, strings.Replace(file, "finnsNyckel: 'SOFTWARE\\Mozilla\\Mozilla Firefox'", "argument: [/S]", 1))
	if _, err := env.clientPolicy(ctx); err == nil || !strings.Contains(err.Error(), "detectKey or detectFile") {
		t.Fatalf("a package without detection: %v", err)
	}
}

// The prepared backup disks are written to the file.
func TestBackupDisksInFile(t *testing.T) {
	env, ms, _, _ := miljoEnv(t)
	if err := os.WriteFile(filepath.Join(env.StateDir, backupDisksFile), []byte(`{"last":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f := ms.export(context.Background(), company.New(), false)
	if strings.Join(f.Backup.Disks, " ") != "EC-BACKUP-1 EC-BACKUP-2" {
		t.Errorf("disks = %v", f.Backup.Disks)
	}
}
