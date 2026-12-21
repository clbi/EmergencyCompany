package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"

	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/services/backuplager"
)

func TestApplyLagerStatus(t *testing.T) {
	bs, err := backupstatus.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-time.Hour).UTC()
	prov := &backuplager.Result{Time: time.Now().UTC(), OK: true}
	applyLagerStatus(bs, backuplager.Status{Disk: "EC-BACKUP-1", Since: since, Size: 100, Free: 900, RestoreTest: prov,
		Cloud: &backuplager.Result{Time: time.Now().UTC(), Error: "nekad"}})
	st := bs.Get()
	if st.Disk.Label != "EC-BACKUP-1" || !st.Disk.Inserted.Equal(since) || st.Disk.Size != 100 || st.Disk.Free != 900 {
		t.Fatalf("disk: %+v", st.Disk)
	}
	if st.RestoreTest == nil || !st.RestoreTest.OK || st.Cloud == nil || st.Cloud.Last.OK || st.Cloud.Last.Error != "nekad" {
		t.Fatalf("prov/moln: %+v %+v", st.RestoreTest, st.Cloud)
	}
	applyLagerStatus(bs, backuplager.Status{})
	if st := bs.Get(); st.Disk.Label != "" || st.Disk.Removed.IsZero() {
		t.Fatalf("urtagen: %+v", st.Disk)
	}
}

func TestBackupKey(t *testing.T) {
	if len(backupWords) != 256 {
		t.Fatalf("%d words", len(backupWords))
	}
	seen := map[string]bool{}
	for _, w := range backupWords {
		if seen[w] || strings.ContainsAny(w, "åäö") {
			t.Fatalf("word %q", w)
		}
		seen[w] = true
	}
	k, err := newBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(k)); n != 24 {
		t.Fatalf("%d words", n)
	}
	in := "  " + strings.ToUpper(strings.ReplaceAll(k, " ", "\n ")) + " "
	if got, err := normalizeBackupKey(in); err != nil || got != k {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := normalizeBackupKey("apple bike"); err == nil {
		t.Fatal("a too short key was accepted")
	}
	if !strings.Contains(formatBackupKey(k), "24. ") {
		t.Fatal(formatBackupKey(k))
	}
}

type applyRuntime struct {
	logRuntime
	applied []agentapi.Workload
}

func (a *applyRuntime) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	a.applied = append(a.applied, w)
	return a.logRuntime.Apply(ctx, w)
}

func TestAdmitBackupHost(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &applyRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{}}}
	fakeHost(t, reg, "vard1", rt)
	env := &Env{Hosts: reg, StateDir: t.TempDir()}
	cfg := backuplager.Config{Listen: "10.0.0.20:443", Clients: env.backupClients()}
	w := agentapi.Workload{Name: "backuplager", Service: "backuplager", Files: map[string]string{"config.json": conductor.MustJSON(cfg), "tls.key": "K"}}
	if err := writeSecretJSON(filepath.Join(env.StateDir, backuplagerWorkloadFile), w); err != nil {
		t.Fatal(err)
	}
	c, _ := reg.Client("vard1")
	s := &conductor.Site{Host: "vard1", Client: c}
	if err := env.admitBackupHost(context.Background(), s); err != nil || len(rt.applied) != 0 {
		t.Fatalf("unchanged client list restarted the backup store: %v %d", err, len(rt.applied))
	}
	time.Sleep(10 * time.Millisecond)
	_ = reg.Add("vard2", "127.0.0.1", 1, "fp2")
	if err := env.admitBackupHost(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(rt.applied) != 1 {
		t.Fatalf("%d", len(rt.applied))
	}
	var got backuplager.Config
	_ = json.Unmarshal([]byte(rt.applied[0].Files["config.json"]), &got)
	if strings.Join(got.Clients, ",") != "dirigent,vard1,vard2" || rt.applied[0].Files["tls.key"] != "K" {
		t.Fatalf("%+v", got)
	}
	if fi, _ := os.Stat(filepath.Join(env.StateDir, backuplagerWorkloadFile)); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
}
