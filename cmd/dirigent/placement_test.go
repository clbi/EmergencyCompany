package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/services/addresses"
)

// moveHost is a host agent with workloads, backup, restore and data purge.
type moveHost struct {
	mu       sync.Mutex
	w        map[string]agentapi.Workload
	backups  []agentapi.BackupRequest
	restores []agentapi.RestoreRequest
	purged   []string
	updated  []string
	guard    agentapi.Guard
	running  bool
}

func newMoveHost() *moveHost { return &moveHost{w: map[string]agentapi.Workload{}} }

func (h *moveHost) Apply(_ context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.w[w.Name] = w
	return agentapi.WorkloadStatus{Name: w.Name, Kind: w.Kind, State: agentapi.Running}, nil
}

func (h *moveHost) Get(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w, ok := h.w[n]
	if !ok {
		return agentapi.WorkloadStatus{}, runtime.ErrNotFound
	}
	return agentapi.WorkloadStatus{Name: w.Name, Kind: agentapi.Container, State: agentapi.Running}, nil
}

func (h *moveHost) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	h.mu.Lock()
	var names []string
	for n := range h.w {
		names = append(names, n)
	}
	h.mu.Unlock()
	var out []agentapi.WorkloadStatus
	for _, n := range names {
		s, _ := h.Get(ctx, n)
		out = append(out, s)
	}
	return out, nil
}

func (h *moveHost) Remove(_ context.Context, n string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.w[n]; !ok {
		return runtime.ErrNotFound
	}
	delete(h.w, n)
	return nil
}

func (h *moveHost) PurgeData(_ context.Context, n string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.purged = append(h.purged, n)
	return nil
}

func (h *moveHost) Start(_ context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.backups = append(h.backups, req)
	h.running = true
	return agentapi.BackupStatus{State: agentapi.BackupRunning}, nil
}

func (h *moveHost) Status() agentapi.BackupStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		h.running = false
		return agentapi.BackupStatus{State: agentapi.BackupRunning}
	}
	var res []agentapi.WorkloadBackup
	if n := len(h.backups); n > 0 {
		for _, w := range h.backups[n-1].Workloads {
			res = append(res, agentapi.WorkloadBackup{Name: w.Name, State: agentapi.BackupDone, Snapshot: "snap" + strconv.Itoa(n), Finished: time.Now().UTC()})
		}
	}
	return agentapi.BackupStatus{State: agentapi.BackupDone, Results: res}
}

func (h *moveHost) Restore(_ context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restores = append(h.restores, req)
	return agentapi.RestoreResult{Target: "/data"}, nil
}

func (h *moveHost) workload(n string) (agentapi.Workload, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w, ok := h.w[n]
	return w, ok
}

func startMoveHost(t *testing.T, reg *hosts.Registry, name string, h *moveHost) {
	t.Helper()
	cert, err := reg.CA().IssueKeyPair(name, pki.Server, []string{"127.0.0.1", name}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info := func() agentapi.HostInfo {
		return agentapi.HostInfo{Hostname: name, Kinds: []agentapi.Kind{agentapi.Container},
			Interfaces: []agentapi.Interface{{Name: "br0", Up: true, Addresses: []string{"127.0.0.1/8"}}}}
	}
	srv := httptest.NewUnstartedServer(hostagent.Handler(h, info, nil, hostagent.WithBackup(h), hostagent.WithGuard(func(_ context.Context, g agentapi.Guard) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.guard = g
		return nil
	})))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add(name, host, p, "fp-"+name); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // the hosts are ordered by when they were paired
}

// A service that company.yaml moves to another host is backed up and
// stopped on the old host, restored and started on the new one with its
// address, and its data on the old host is deleted after 30 days (ADR 0024).
func TestMoveService(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vard1, vard2 := newMoveHost(), newMoveHost()
	startMoveHost(t, reg, "vard1", vard1)
	startMoveHost(t, reg, "vard2", vard2)
	env.Hosts = reg
	sec, _ := openSecrets(env.StateDir)
	env.Secrets = sec
	for k, v := range map[string]string{"backup.losenord": "apa bil",
		"socd.klient.vard1.crt": "C1", "socd.klient.vard1.key": "K1", "socd.klient.vard2.crt": "C2", "socd.klient.vard2.key": "K2"} {
		if _, err := sec.get(k, func() (string, error) { return v, nil }); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(env.StateDir, companyCAFile), pki.EncodeCert(reg.CA().Cert), 0o644)
	_ = writeJSONFile(filepath.Join(env.StateDir, backupStoreFile), backupStoreConn{URL: "https://10.20.0.20:443", ServerName: "backup.contoso.se"})
	env.backups = newBackupRunner(env, nil)
	env.backups.poll = time.Millisecond
	defer func(d time.Duration) { deployCheckInterval = d }(deployCheckInterval)
	deployCheckInterval = time.Millisecond
	// The vault runs on the router, deployed before the places were recorded.
	_, _ = vard1.Apply(ctx, agentapi.Workload{Name: "vault", Data: true})

	deployVault := func() {
		t.Helper()
		e, err := plan.New(addPlacementReads([]plan.Step{{ID: "vault", Title: "Vault", Run: func(ctx context.Context, sc *plan.StepContext) error {
			s, err := env.site(ctx, sc, false)
			if err != nil {
				return err
			}
			return env.deployOnly(ctx, sc, s, agentapi.Workload{Name: "vault", Service: "vault", HostNetwork: true, Data: true})
		}}}), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.Preset(map[string]string{"company.name": "Contoso AB", "company.domain": "contoso.se", "network.subnet": "10.20.0.0/24"})
		if err := e.Run(ctx); err != nil {
			t.Fatal(err)
		}
		for _, st := range e.Snapshot() {
			if st.State != plan.Done {
				t.Fatalf("%s: %s %s", st.ID, st.State, st.Error)
			}
		}
	}

	commitFile(t, ms, "version: 1\nforetag: {namn: Contoso AB, doman: contoso.se}\nnatverk: {subnat: 10.20.0.0/24}\nvarder: [{namn: vard1}, {namn: vard2, tjanster: [valv]}]\n")
	deployVault()
	if _, ok := vard1.workload("vault"); ok {
		t.Fatal("the vault still runs on vard1")
	}
	if len(vard1.backups) != 1 || len(vard1.backups[0].Workloads) != 1 || vard1.backups[0].Workloads[0].Name != "vault" || vard1.backups[0].Cert != "C1" {
		t.Fatalf("backup on vard1: %+v", vard1.backups)
	}
	if _, ok := vard2.workload("vault"); !ok {
		t.Fatal("the vault does not run on vard2")
	}
	if len(vard2.restores) != 1 || vard2.restores[0].Workload != "vault" || vard2.restores[0].Snapshot != "snap1" || vard2.restores[0].Cert != "C2" {
		t.Fatalf("restore on vard2: %+v", vard2.restores)
	}
	// The vault's address (10.20.0.12) moves with it.
	w, ok := vard2.workload(addressesWorkload)
	if !ok {
		t.Fatal("vard2 got no service addresses")
	}
	var cfg addresses.Config
	if err := json.Unmarshal([]byte(w.Files["config.json"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Card != "br0" || !slices.Equal(cfg.Addresses, []string{"10.20.0.12"}) || !slices.Contains(cfg.Release, "10.20.0.10") || slices.Contains(cfg.Release, "10.20.0.12") {
		t.Fatalf("addresses on vard2: %+v", cfg)
	}
	if _, ok := vard1.workload(addressesWorkload); ok {
		t.Fatal("the router keeps its addresses with the firewall")
	}
	s := &conductor.Site{RouterHost: "vard1"}
	s.Addr, _ = conductor.PlanAddresses("10.20.0.0/24")
	keep, release := env.routerAddresses(ctx, s)
	if slices.Contains(keep, "10.20.0.12") || !slices.Equal(release, []string{"10.20.0.12"}) {
		t.Fatalf("router: keep %v, release %v", keep, release)
	}

	// The file shows where the vault runs.
	f := ms.export(ctx, company.New(), false)
	if p := f.Placement(); p["vault"] != "vard2" {
		t.Fatalf("export: %v", p)
	}

	// Run again: nothing moves.
	deployVault()
	if len(vard1.backups) != 1 || len(vard2.restores) != 1 {
		t.Fatal("the vault moved again")
	}

	// Back to the router within 30 days: the data left on vard1 is in use
	// again and is not deleted; the data on vard2 is.
	commitFile(t, ms, "version: 1\nforetag: {namn: Contoso AB, doman: contoso.se}\nnatverk: {subnat: 10.20.0.0/24}\nvarder: [{namn: vard1, tjanster: [valv]}, {namn: vard2}]\n")
	deployVault()
	if _, ok := vard1.workload("vault"); !ok || len(vard1.restores) != 1 || vard1.restores[0].Snapshot != "snap1" {
		t.Fatalf("the vault did not come back: %+v", vard1.restores)
	}
	w, _ = vard2.workload(addressesWorkload)
	cfg = addresses.Config{}
	if err := json.Unmarshal([]byte(w.Files["config.json"]), &cfg); err != nil || len(cfg.Addresses) != 0 || !slices.Contains(cfg.Release, "10.20.0.12") {
		t.Fatalf("vard2 still keeps the vault's address: %+v %v", cfg, err)
	}
	p, _ := env.loadPlacements()
	if len(p.Moved) != 1 || p.Moved[0].From != "vard2" || p.Deployed["vault"] != "vard1" {
		t.Fatalf("placements: %+v %+v", p, p.Moved)
	}
	env.purgeMoved(ctx, slog.New(slog.DiscardHandler), time.Now().Add(29*24*time.Hour))
	if len(vard2.purged) != 0 {
		t.Fatal("the data was deleted before 30 days")
	}
	env.purgeMoved(ctx, slog.New(slog.DiscardHandler), time.Now().Add(31*24*time.Hour))
	if !slices.Equal(vard2.purged, []string{"vault"}) || len(vard1.purged) != 0 {
		t.Fatalf("purged: vard1 %v, vard2 %v", vard1.purged, vard2.purged)
	}
	if p, _ := env.loadPlacements(); len(p.Moved) != 0 {
		t.Fatalf("still listed: %+v", p.Moved)
	}
}

// A service placed on a host that is switched off is not moved: it keeps
// running where it is and the step says why.
func TestMoveServiceHostDown(t *testing.T) {
	old := hostStarts
	defer func() { hostStarts = old }()
	hostStarts = 0
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vard1 := newMoveHost()
	startMoveHost(t, reg, "vard1", vard1)
	if err := reg.Add("vard2", "127.0.0.1", 1, "fp"); err != nil {
		t.Fatal(err)
	}
	env.Hosts = reg
	_, _ = vard1.Apply(ctx, agentapi.Workload{Name: "vault", Data: true})
	commitFile(t, ms, "version: 1\nforetag: {namn: Contoso AB, doman: contoso.se}\nvarder: [{namn: vard2, tjanster: [valv]}]\n")
	e, _ := plan.New([]plan.Step{{ID: "vault", Title: "Vault", Run: func(ctx context.Context, sc *plan.StepContext) error {
		_, err := env.site(ctx, sc, false)
		return err
	}}}, nil, nil)
	e.Preset(map[string]string{"company.name": "Contoso AB", "company.domain": "contoso.se", "network.subnet": "10.20.0.0/24"})
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = e.Run(runCtx)
	if st := e.Snapshot()[0]; st.State != plan.Failed {
		t.Fatalf("%+v", st)
	}
	if _, ok := vard1.workload("vault"); !ok {
		t.Fatal("the vault was stopped on vard1")
	}
}

// The conductor's table of movable services is the one the file accepts.
func TestMovablesMatchFile(t *testing.T) {
	var names []string
	for _, m := range movables {
		names = append(names, m.name)
		if !slices.Contains(conductor.ServiceNames, m.address) {
			t.Errorf("%s: the address %q is not in conductor.ServiceNames", m.name, m.address)
		}
	}
	if !slices.Equal(names, company.MovableServices) {
		t.Fatalf("conductor %v, file %v", names, company.MovableServices)
	}
	ids := map[string]bool{}
	for _, s := range Steps(&Env{}) {
		ids[s.ID] = true
	}
	for _, m := range movables {
		if !ids[m.name] {
			t.Errorf("no step %q", m.name)
		}
	}
}

// Moving a service in the file reruns the router step and the service's
// step, and nothing else.
func TestMoveReconciles(t *testing.T) {
	noop := func(context.Context, *plan.StepContext) error { return nil }
	e, err := plan.New(addPlacementReads([]plan.Step{{ID: "router", Run: noop}, {ID: "vault", Run: noop}, {ID: "chat", Run: noop},
		{ID: "windeploy", Run: noop}, {ID: "windowsmedia", Run: noop}, {ID: "ubuntumedia", Run: noop}, {ID: "windowsvm", Run: noop}}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := company.Parse([]byte("version: 1\nforetag: {}\nvarder: [{namn: vard1, tjanster: [valv, windeploy]}, {namn: vard2}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cur := old.Copy()
	cur.Hosts[0].Services, cur.Hosts[1].Services = []string{"windeploy"}, []string{"vault"}
	if got := e.Affected(change(old, cur, company.Diff(old, cur))); !slices.Equal(got, []string{"router", "vault"}) {
		t.Fatalf("valv: %v", got)
	}
	cur = old.Copy()
	cur.Hosts[0].Services, cur.Hosts[1].Services = []string{"vault"}, []string{"windeploy"}
	if got := e.Affected(change(old, cur, company.Diff(old, cur))); !slices.Equal(got, []string{"router", "windeploy", "windowsmedia", "ubuntumedia"}) {
		t.Fatalf("windeploy: %v", got)
	}
}
