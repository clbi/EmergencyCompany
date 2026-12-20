package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clbi/emergencycompany/internal/backupstatus"
)

func TestBackupAPI(t *testing.T) {
	st, err := backupstatus.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Enable("01:00", map[string][]string{"vard1": {"ldap"}})
	_ = st.RecordBackup(backupstatus.Backup{Host: "vard1", Workload: "ldap", OK: true, Files: 7, Bytes: 2048})
	_ = st.DiskInserted("EC-BACKUP-1", st.Get().Workloads[0].LastOK)
	rec := httptest.NewRecorder()
	backupAPI(st).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	var s backupstatus.State
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if !s.Enabled || len(s.Workloads) != 1 || s.Workloads[0].LastFiles != 7 || s.Disk.Label != "EC-BACKUP-1" {
		t.Fatalf("%+v", s)
	}
}
