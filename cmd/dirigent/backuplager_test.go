package main

import (
	"strings"
	"testing"
	"time"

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
		t.Fatalf("%d ord", len(backupWords))
	}
	seen := map[string]bool{}
	for _, w := range backupWords {
		if seen[w] || strings.ContainsAny(w, "åäö") {
			t.Fatalf("ord %q", w)
		}
		seen[w] = true
	}
	k, err := newBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(k)); n != 24 {
		t.Fatalf("%d ord", n)
	}
	in := "  " + strings.ToUpper(strings.ReplaceAll(k, " ", "\n ")) + " "
	if got, err := normalizeBackupKey(in); err != nil || got != k {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := normalizeBackupKey("apa bil"); err == nil {
		t.Fatal("för kort nyckel godtogs")
	}
	if !strings.Contains(formatBackupKey(k), "24. ") {
		t.Fatal(formatBackupKey(k))
	}
}
