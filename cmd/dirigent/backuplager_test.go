package main

import (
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
