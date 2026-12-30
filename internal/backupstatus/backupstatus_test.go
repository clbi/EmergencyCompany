package backupstatus

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func open(t *testing.T) (*Store, *clock, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	st, err := Open(t.TempDir(), slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	st.now = c.now
	return st, c, &buf
}

func TestOverdue(t *testing.T) {
	st, c, buf := open(t)
	if err := st.Enable("01:00", map[string][]string{"vard1": {"ldap", "idp"}}); err != nil {
		t.Fatal(err)
	}
	_ = st.RecordBackup(Backup{Host: "vard1", Workload: "ldap", OK: true, Files: 3})
	c.t = c.t.Add(25 * time.Hour)
	st.Check()
	if buf.Len() != 0 {
		t.Fatalf("alert too early: %s", buf)
	}
	_ = st.RecordBackup(Backup{Host: "vard1", Workload: "idp", OK: false, Error: "the store is missing"})
	c.t = c.t.Add(2 * time.Hour)
	st.Check()
	out := buf.String()
	if !strings.Contains(out, "no successful backup") || !strings.Contains(out, "workload=ldap") ||
		!strings.Contains(out, "workload=idp") || !strings.Contains(out, "last=never") || !strings.Contains(out, `error="the store is missing"`) {
		t.Fatalf("wrong log lines:\n%s", out)
	}
	buf.Reset()
	c.t = c.t.Add(time.Hour)
	st.Check()
	if buf.Len() != 0 {
		t.Fatalf("the same alert was logged again within a day: %s", buf)
	}
	s := st.Get()
	for _, w := range s.Workloads {
		if !w.Overdue {
			t.Errorf("%s borde vara sen", w.Workload)
		}
	}
	_ = st.RecordBackup(Backup{Host: "vard1", Workload: "ldap", OK: true})
	if st.Get().Workloads[1].Overdue {
		t.Error("ldap is still late after a successful backup")
	}
}

func TestNotEnabled(t *testing.T) {
	st, c, buf := open(t)
	_ = st.RecordBackup(Backup{Host: "vard1", Workload: "ldap", OK: true})
	c.t = c.t.Add(72 * time.Hour)
	st.Check()
	if buf.Len() != 0 {
		t.Fatalf("alert although the backup is not deployed: %s", buf)
	}
}

func TestDisk(t *testing.T) {
	st, c, buf := open(t)
	_ = st.Enable("01:00", nil)
	_ = st.DiskInserted("EC-BACKUP-1", time.Time{})
	c.t = c.t.Add(8 * 24 * time.Hour)
	_ = st.DiskInserted("EC-BACKUP-1", time.Time{}) // the same disk again
	s := st.Get()
	if !s.SwapDue || s.DiskOverdue {
		t.Fatalf("after 8 days: reminder=%v alert=%v", s.SwapDue, s.DiskOverdue)
	}
	st.Check()
	if buf.Len() != 0 {
		t.Fatalf("alert too early: %s", buf)
	}
	c.t = c.t.Add(7 * 24 * time.Hour)
	st.Check()
	if !strings.Contains(buf.String(), "the same backup disk has been in for a long time") || !strings.Contains(buf.String(), "disk=EC-BACKUP-1") {
		t.Fatalf("no alert after 15 days: %s", buf)
	}
	_ = st.DiskRemoved(time.Time{})
	_ = st.DiskInserted("EC-BACKUP-2", time.Time{})
	s = st.Get()
	if s.SwapDue || s.Disk.Label != "EC-BACKUP-2" || !s.Disk.Removed.Equal(c.t) {
		t.Fatalf("after swap: %+v", s)
	}
}

func TestUnusual(t *testing.T) {
	st, c, buf := open(t)
	for i := range 6 {
		_ = st.RecordBackup(Backup{Host: "vard1", Workload: "fileserver", OK: true, Files: int64(300 + i*10)})
		c.t = c.t.Add(24 * time.Hour)
	}
	if buf.Len() != 0 {
		t.Fatalf("alert for ordinary backups: %s", buf)
	}
	_ = st.RecordBackup(Backup{Host: "vard1", Workload: "fileserver", OK: true, Files: 40000})
	if !strings.Contains(buf.String(), "unusually many changed files in backup") || !strings.Contains(buf.String(), "files_changed=40000") {
		t.Fatalf("no alert: %s", buf)
	}
	if !st.Get().Workloads[0].Unusual {
		t.Error("the GUI does not show that the backup is unusual")
	}
	// Few changed files in absolute numbers is never unusual.
	buf.Reset()
	st2, _, buf2 := open(t)
	for range 5 {
		_ = st2.RecordBackup(Backup{Host: "h", Workload: "ldap", OK: true, Files: 2})
	}
	_ = st2.RecordBackup(Backup{Host: "h", Workload: "ldap", OK: true, Files: 200})
	if buf2.Len() != 0 {
		t.Fatalf("alert for 200 files: %s", buf2)
	}
}

func TestPersist(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir, nil)
	_ = st.Enable("01:00", map[string][]string{"vard1": {"ldap"}})
	_ = st.DiskInserted("EC-BACKUP-3", time.Time{})
	_ = st.SetCloud("s3.exempel.se/backup")
	_ = st.RecordCloud(Result{OK: true})
	_ = st.RecordRestoreTest(Result{OK: false, Error: "kontrollsumma"})
	st2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := st2.Get()
	if !s.Enabled || s.Disk.Label != "EC-BACKUP-3" || s.Cloud == nil || s.Cloud.Bucket != "s3.exempel.se/backup" ||
		!s.Cloud.Last.OK || s.RestoreTest == nil || s.RestoreTest.Error != "kontrollsumma" || len(s.Workloads) != 1 {
		t.Fatalf("the state was not saved: %+v", s)
	}
}

func TestSchedule(t *testing.T) {
	for in, want := range map[string]string{"1:30": "01:30", "23.15": "23:15", " 00:00 ": "00:00", "04:00": "04:00",
		"02:00": "", "03:59": "", "25:00": "", "ett": ""} {
		got, err := ParseSchedule(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	st, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Enable("01:00", nil)
	if err := st.SetSchedule("22:30"); err != nil {
		t.Fatal(err)
	}
	// The plan runs Enable again; the chosen time remains.
	_ = st.Enable("01:00", nil)
	if s := st.Get().Schedule; s != "22:30" {
		t.Fatal(s)
	}
}
