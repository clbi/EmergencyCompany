package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
		{Name: "socd", State: agentapi.BackupFailed, Detail: "no backup disk", Finished: now},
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
		t.Fatalf("request: %+v", fb.req)
	}
	got := map[string]*backupstatus.Workload{}
	for _, w := range bs.Get().Workloads {
		got[w.Workload] = w
	}
	if w := got["ldap"]; w.LastOK.IsZero() || w.LastFiles != 3 || w.LastBytes != 100 {
		t.Fatalf("ldap: %+v", w)
	}
	if w := got["socd"]; !w.LastOK.IsZero() || w.LastError != "no backup disk" {
		t.Fatalf("socd: %+v", w)
	}
	if w := got["valv"]; w.LastError == "" {
		t.Fatalf("vault was missing but not counted as failed: %+v", w)
	}
}

type fakeRestorer struct {
	fakeBackuper
	got agentapi.RestoreRequest
}

func (f *fakeRestorer) Restore(_ context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error) {
	f.got = req
	return agentapi.RestoreResult{Target: "/data/utdelningar/ekonomi/restored-x/Avtal"}, nil
}

func TestBackupRestore(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeRestorer{}
	cert, _ := reg.CA().IssueKeyPair("vard1", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(vardagent.Handler(&logRuntime{}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil, vardagent.WithBackup(fr)))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add("vard1", host, p, "fp"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sec, _ := openSecrets(dir)
	for k, v := range map[string]string{"backup.losenord": "apa bil", "socd.klient.vard1.crt": "C", "socd.klient.vard1.key": "K"} {
		if _, err := sec.get(k, func() (string, error) { return v, nil }); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, companyCAFile), pki.EncodeCert(reg.CA().Cert), 0o644)
	_ = writeJSONFile(filepath.Join(dir, backuplagerFile), backuplagerConn{URL: "https://10.0.0.20:443", ServerName: "backup.foretaget.se"})
	r := newBackupRunner(&Env{Hosts: reg, StateDir: dir, Secrets: sec}, nil)
	res, err := r.restore(context.Background(), restoreRequest{Host: "vard1", Workload: "filserver", Snapshot: "abcdef12", Path: "utdelningar/ekonomi/Avtal"})
	if err != nil || !strings.Contains(res.Target, "Avtal") {
		t.Fatalf("%+v %v", res, err)
	}
	g := fr.got
	if g.Repository != "rest:https://10.0.0.20:443/foretag/" || g.Password != "apa bil" || g.Cert != "C" || g.Workload != "filserver" || g.Path != "utdelningar/ekonomi/Avtal" {
		t.Fatalf("request: %+v", g)
	}
	if _, err := r.restore(context.Background(), restoreRequest{Host: "dirigent", Workload: "dirigent", Snapshot: "abcdef12"}); err == nil {
		t.Fatal("the conductor was restored from the page")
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

func TestScheduleAPI(t *testing.T) {
	bs, err := backupstatus.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := newBackupRunner(&Env{Backup: bs}, nil)
	if r.schedule() != defaultBackupTime {
		t.Fatal(r.schedule())
	}
	post := func(body string) int {
		w := httptest.NewRecorder()
		r.scheduleAPI().ServeHTTP(w, httptest.NewRequest("POST", "/api/backup/klockslag", strings.NewReader(body)))
		return w.Code
	}
	if c := post(`{"time":"02:30"}`); c != 400 {
		t.Fatalf("02:30 was accepted: %d", c)
	}
	if c := post(`{"time":"22:15"}`); c != 200 || r.schedule() != "22:15" {
		t.Fatalf("%d %s", c, r.schedule())
	}
	select {
	case <-r.rescheduled:
	default:
		t.Fatal("Run was not woken")
	}
}
