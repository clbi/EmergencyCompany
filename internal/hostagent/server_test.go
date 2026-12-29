package hostagent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hostbackup"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/programupdate"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/runtime"
)

type fakeRuntime struct {
	mu sync.Mutex
	w  map[string]agentapi.Workload
}

func (f *fakeRuntime) Apply(_ context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.w[w.Name] = w
	return agentapi.WorkloadStatus{Name: w.Name, Kind: w.Kind, Image: w.Image, State: agentapi.Running}, nil
}
func (f *fakeRuntime) Get(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.w[n]
	if !ok {
		return agentapi.WorkloadStatus{}, runtime.ErrNotFound
	}
	return agentapi.WorkloadStatus{Name: n, Kind: w.Kind, State: agentapi.Running}, nil
}
func (f *fakeRuntime) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	var out []agentapi.WorkloadStatus
	f.mu.Lock()
	names := make([]string, 0, len(f.w))
	for n := range f.w {
		names = append(names, n)
	}
	f.mu.Unlock()
	for _, n := range names {
		s, _ := f.Get(ctx, n)
		out = append(out, s)
	}
	return out, nil
}
func (f *fakeRuntime) Logs(ctx context.Context, n string, lines int) (string, error) {
	if _, err := f.Get(ctx, n); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d lines from %s\n", lines, n), nil
}
func (f *fakeRuntime) Remove(_ context.Context, n string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.w[n]; !ok {
		return runtime.ErrNotFound
	}
	delete(f.w, n)
	return nil
}

func TestAPIOverMutualTLS(t *testing.T) {
	ca, _ := pki.NewCA("dirigent-ca")
	srvCert, _ := ca.IssueKeyPair("vard1", pki.Server, []string{"127.0.0.1"}, time.Hour)
	cliCert, _ := ca.IssueKeyPair("dirigent", pki.Client, nil, time.Hour)

	rt := &fakeRuntime{w: map[string]agentapi.Workload{}}
	srv := httptest.NewUnstartedServer(Handler(rt, func() agentapi.HostInfo {
		return agentapi.HostInfo{Hostname: "vard1", Kinds: []agentapi.Kind{agentapi.Container}}
	}, nil))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	c := agentapi.NewClient(srv.URL, &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{cliCert}, MinVersion: tls.VersionTLS13})
	ctx := context.Background()

	info, err := c.Info(ctx)
	if err != nil || info.Hostname != "vard1" {
		t.Fatalf("info: %+v %v", info, err)
	}
	s, err := c.Apply(ctx, agentapi.Workload{Name: "dns", Kind: agentapi.Container, Image: "ec/dns:1"})
	if err != nil || s.State != agentapi.Running {
		t.Fatalf("apply: %+v %v", s, err)
	}
	if _, err := c.Apply(ctx, agentapi.Workload{Name: "Ogiltigt Namn", Kind: agentapi.Container}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if text, err := c.Logs(ctx, "dns", 20); err != nil || text != "20 lines from dns\n" {
		t.Fatalf("logs: %q %v", text, err)
	}
	if _, err := c.Logs(ctx, "missing", 20); err == nil {
		t.Fatal("log for a workload that does not exist")
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := c.Remove(ctx, "dns"); err != nil {
		t.Fatal(err)
	}
	var apiErr *agentapi.Error
	if _, err := c.Get(ctx, "dns"); !errors.As(err, &apiErr) {
		t.Fatalf("expected an API error, got %v", err)
	}

	// Without a client certificate the connection must be refused.
	anon := agentapi.NewClient(srv.URL, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13})
	if _, err := anon.Info(ctx); err == nil {
		t.Fatal("connection without a client certificate accepted")
	}
}

func TestSetLogging(t *testing.T) {
	var got agentapi.Logging
	h := Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil,
		WithLogging(func(l agentapi.Logging) error {
			if l.Address == "" {
				return errors.New("address missing")
			}
			got = l
			return nil
		}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	c := agentapi.NewClient(srv.URL, nil)
	if err := c.SetLogging(context.Background(), agentapi.Logging{Address: "10.20.0.15:6514", ServerName: "soc.exempel.se"}); err != nil {
		t.Fatal(err)
	}
	if got.ServerName != "soc.exempel.se" {
		t.Fatalf("fick %+v", got)
	}
	var apiErr *agentapi.Error
	if err := c.SetLogging(context.Background(), agentapi.Logging{}); !errors.As(err, &apiErr) {
		t.Fatalf("expected an API error, got %v", err)
	}
	// Without WithLogging the endpoint does not exist.
	plain := httptest.NewServer(Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil))
	defer plain.Close()
	if err := agentapi.NewClient(plain.URL, nil).SetLogging(context.Background(), agentapi.Logging{Address: "x:1"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSetCCCP(t *testing.T) {
	var got agentapi.CCCP
	h := Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil,
		WithCCCP(func(c agentapi.CCCP) error {
			if c.Server == "" {
				return errors.New("server missing")
			}
			got = c
			return nil
		}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	c := agentapi.NewClient(srv.URL, nil)
	if err := c.SetCCCP(context.Background(), agentapi.CCCP{Server: "https://cccp.exempel.se", Token: "t", Address: "10.20.0.20"}); err != nil {
		t.Fatal(err)
	}
	if got.Address != "10.20.0.20" {
		t.Fatalf("fick %+v", got)
	}
	var apiErr *agentapi.Error
	if err := c.SetCCCP(context.Background(), agentapi.CCCP{}); !errors.As(err, &apiErr) {
		t.Fatalf("expected an API error, got %v", err)
	}
}

type fakeBackup struct {
	mu   sync.Mutex
	last agentapi.BackupRequest
	st   agentapi.BackupStatus
}

func (f *fakeBackup) Start(_ context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.st.State == agentapi.BackupRunning {
		return agentapi.BackupStatus{}, hostbackup.ErrBusy
	}
	if req.Repository == "" {
		return agentapi.BackupStatus{}, errors.New("repository missing")
	}
	f.last = req
	f.st = agentapi.BackupStatus{State: agentapi.BackupRunning}
	return f.st, nil
}

func (f *fakeBackup) Status() agentapi.BackupStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st
}

func TestBackupAPI(t *testing.T) {
	fb := &fakeBackup{}
	srv := httptest.NewServer(Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil, WithBackup(fb)))
	defer srv.Close()
	c := agentapi.NewClient(srv.URL, nil)
	ctx := context.Background()
	if st, err := c.Backup(ctx); err != nil || st.State != "" {
		t.Fatalf("before the first backup: %+v %v", st, err)
	}
	var apiErr *agentapi.Error
	if _, err := c.StartBackup(ctx, agentapi.BackupRequest{}); !errors.As(err, &apiErr) {
		t.Fatalf("expected an API error, got %v", err)
	}
	req := agentapi.BackupRequest{Repository: "rest:https://backup.exempel.se/foretag/", Password: "x", PlanVersion: "3",
		Workloads: []agentapi.BackupWorkload{{Name: "ldap", Method: agentapi.BackupPause}}}
	st, err := c.StartBackup(ctx, req)
	if err != nil || st.State != agentapi.BackupRunning || fb.last.Workloads[0].Name != "ldap" {
		t.Fatalf("start: %+v %v", st, err)
	}
	if _, err := c.StartBackup(ctx, req); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("a second backup at the same time: %v", err)
	}
	if st, _ := c.Backup(ctx); st.State != agentapi.BackupRunning {
		t.Fatalf("status: %+v", st)
	}
}

// TestProgramAndKernelFromTheSameRelease sends a release as the conductor does:
// the programs first and the kernel in a call of its own. The version file lists
// both, and the programs must be accepted before the kernel has arrived.
func TestProgramAndKernelFromTheSameRelease(t *testing.T) {
	const kver = "6.8.0-94-generic"
	dir := t.TempDir()
	pack := func(name string, files map[string]string) (string, release.File) {
		var b bytes.Buffer
		zw, _ := zstd.NewWriter(&b)
		tw := tar.NewWriter(zw)
		for n, body := range files {
			_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte(body))
		}
		_ = tw.Close()
		_ = zw.Close()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b.Bytes())
		return p, release.File{Name: name, Size: int64(b.Len()), SHA256: hex.EncodeToString(sum[:])}
	}
	programs, pf := pack(programupdate.Artifact, map[string]string{"vardagent": "v2"})
	kernel, kf := pack(programupdate.KernelArtifact, map[string]string{programupdate.KernelVersionFile: kver + "\n", "uki.efi": "MZ"})
	man, _ := json.Marshal(release.Manifest{Version: "v2026.12.28", Files: []release.File{pf, kf}})
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := release.Sign(priv, man)

	script := filepath.Join(dir, "install")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nls \"$1\" >> "+dir+"/log\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	restarted := make(chan struct{})
	inst := &programupdate.Installer{Current: "v2026.12.27", Key: base64.StdEncoding.EncodeToString(pub), Script: script, KernelScript: script, TempDir: dir}
	srv := httptest.NewServer(Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil,
		WithProgram(inst, filepath.Join(dir, "received"), func() { close(restarted) })))
	defer srv.Close()
	c := agentapi.NewClient(srv.URL, nil)
	ctx := context.Background()

	if res, err := c.InstallProgram(ctx, man, sig, programs); err != nil || res.Version != "v2026.12.28" {
		t.Fatalf("the programs: %+v %v", res, err)
	}
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("the host agent did not restart")
	}
	if res, err := c.InstallKernel(ctx, man, sig, kernel); err != nil || res.Kernel != kver {
		t.Fatalf("the kernel: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "log")); string(b) != "vardagent\nkarnversion\nuki.efi\n" {
		t.Fatalf("installed: %q", b)
	}
}
