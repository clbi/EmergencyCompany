package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

type fakeBackuper struct {
	mu    sync.Mutex
	req   agentapi.BackupRequest
	calls int
}

func (f *fakeBackuper) Start(_ context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.req = req
	return agentapi.BackupStatus{State: agentapi.BackupRunning}, nil
}

func (f *fakeBackuper) Status() agentapi.BackupStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls < 2 {
		return agentapi.BackupStatus{State: agentapi.BackupRunning}
	}
	now := time.Now().UTC()
	return agentapi.BackupStatus{State: agentapi.BackupFailed, Results: []agentapi.WorkloadBackup{
		{Name: "ldap", State: agentapi.BackupDone, FilesChanged: 3, Bytes: 100, Snapshot: "abc", Finished: now},
		{Name: "socd", State: agentapi.BackupFailed, Detail: "ingen backupdisk", Finished: now},
	}}
}

func TestBackupRunHost(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeBackuper{}
	cert, _ := reg.CA().IssueKeyPair("vard1", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(vardagent.Handler(&logRuntime{}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil, vardagent.WithBackup(fb)))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add("vard1", host, p, "fp"); err != nil {
		t.Fatal(err)
	}
	bs, _ := backupstatus.Open(t.TempDir(), nil)
	if err := bs.Enable("01:00", map[string][]string{"vard1": {"ldap", "socd", "valv"}}); err != nil {
		t.Fatal(err)
	}
	env := &Env{Hosts: reg, Backup: bs}
	r := newBackupRunner(env, nil)
	r.poll = 10 * time.Millisecond
	c, _ := reg.Client("vard1")
	r.runHost(context.Background(), "vard1", c, agentapi.BackupRequest{Repository: "rest:https://x/foretag/",
		Workloads: []agentapi.BackupWorkload{{Name: "ldap"}, {Name: "socd"}, {Name: "valv"}}})
	if fb.req.Repository != "rest:https://x/foretag/" || len(fb.req.Workloads) != 3 {
		t.Fatalf("begäran: %+v", fb.req)
	}
	got := map[string]*backupstatus.Workload{}
	for _, w := range bs.Get().Workloads {
		got[w.Workload] = w
	}
	if w := got["ldap"]; w.LastOK.IsZero() || w.LastFiles != 3 || w.LastBytes != 100 {
		t.Fatalf("ldap: %+v", w)
	}
	if w := got["socd"]; !w.LastOK.IsZero() || w.LastError != "ingen backupdisk" {
		t.Fatalf("socd: %+v", w)
	}
	if w := got["valv"]; w.LastError == "" {
		t.Fatalf("valv saknades men räknades inte som misslyckad: %+v", w)
	}
}

func TestNextBackup(t *testing.T) {
	now := time.Date(2026, 12, 20, 22, 0, 0, 0, time.UTC)
	if got := nextBackup(now, "01:00"); !got.Equal(time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)) {
		t.Fatal(got)
	}
	if got := nextBackup(now, "23:30"); !got.Equal(time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC)) {
		t.Fatal(got)
	}
}
