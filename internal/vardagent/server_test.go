package vardagent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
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
	return fmt.Sprintf("%d rader från %s\n", lines, n), nil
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
		t.Fatal("ogiltigt namn godtogs")
	}
	if text, err := c.Logs(ctx, "dns", 20); err != nil || text != "20 rader från dns\n" {
		t.Fatalf("logs: %q %v", text, err)
	}
	if _, err := c.Logs(ctx, "saknas", 20); err == nil {
		t.Fatal("logg för arbetslast som inte finns")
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
		t.Fatalf("väntade API-fel, fick %v", err)
	}

	// Utan klientcertifikat ska anslutningen nekas.
	anon := agentapi.NewClient(srv.URL, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13})
	if _, err := anon.Info(ctx); err == nil {
		t.Fatal("anslutning utan klientcertifikat godtogs")
	}
}

func TestSetLogging(t *testing.T) {
	var got agentapi.Logging
	h := Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil,
		WithLogging(func(l agentapi.Logging) error {
			if l.Address == "" {
				return errors.New("adress saknas")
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
		t.Fatalf("väntade API-fel, fick %v", err)
	}
	// Utan WithLogging finns inte endpointen.
	plain := httptest.NewServer(Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil))
	defer plain.Close()
	if err := agentapi.NewClient(plain.URL, nil).SetLogging(context.Background(), agentapi.Logging{Address: "x:1"}); err == nil {
		t.Fatal("väntade fel")
	}
}

func TestSetCCCP(t *testing.T) {
	var got agentapi.CCCP
	h := Handler(&fakeRuntime{w: map[string]agentapi.Workload{}}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil,
		WithCCCP(func(c agentapi.CCCP) error {
			if c.Server == "" {
				return errors.New("server saknas")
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
		t.Fatalf("väntade API-fel, fick %v", err)
	}
}
