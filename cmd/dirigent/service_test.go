package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
)

// deployService gives a service its certificate and CA and starts it on the
// site's host. A service that keeps restarting fails with its log.
func TestDeployService(t *testing.T) {
	defer func(d time.Duration) { deployCheckInterval = d }(deployCheckInterval)
	deployCheckInterval = time.Millisecond

	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &recordingRuntime{logRuntime: logRuntime{w: map[string]agentapi.WorkloadStatus{}}}
	hoststest.Pair(t, reg, "router", rt, nil)
	dir := t.TempDir()
	secs, _ := openSecrets(dir)
	// A certificate already issued by the company's PKI is used again.
	_, _, _ = (&Env{Secrets: secs}).storePair("vault", "CRT", "KEY")
	env := &Env{Hosts: reg, Secrets: secs, StateDir: dir}
	// Any CA will do as the company's in the test; it is only passed on.
	companyCA := pki.EncodeCert(mustCA(t).Cert)
	if err := os.WriteFile(filepath.Join(dir, companyCAFile), companyCA, 0o644); err != nil {
		t.Fatal(err)
	}
	ap, _ := conductor.PlanAddresses("10.20.0.0/24")
	c, _ := reg.Client("router")
	s := &conductor.Site{Domain: "contoso.se", Addr: ap, Host: "router", RouterHost: "router", Client: c}

	sv := conductor.Service{Name: conductor.SvcVault, What: "the vault", CA: conductor.CompanyCA,
		Workload: agentapi.Workload{Name: "vault", Service: "vault", Files: map[string]string{"config.json": "{}"}}}
	if got := sv.CertNames(s); len(got) != 2 || got[0] != "vault.contoso.se" || got[1] != "10.20.0.12" {
		t.Fatalf("cert names %v", got)
	}
	// Computers have the old address saved (ADR 0053).
	if got := (conductor.Service{Name: conductor.SvcClients}).CertNames(s); !slices.Contains(got, "clients.contoso.se") || !slices.Contains(got, "klient.contoso.se") {
		t.Fatalf("client management's cert names %v", got)
	}
	run := func(sv conductor.Service) error {
		e, _ := plan.New([]plan.Step{{ID: "x", Run: func(ctx context.Context, sc *plan.StepContext) error {
			_, err := env.deployService(ctx, sc, s, sv)
			return err
		}}}, nil, nil)
		if err := e.Run(context.Background()); err != nil {
			return fmt.Errorf("%w: %s", err, e.Snapshot()[0].Error)
		}
		return nil
	}
	if err := run(sv); err != nil {
		t.Fatal(err)
	}
	w := rt.applied["vault"]
	if w.Files["tls.crt"] != "CRT" || w.Files["tls.key"] != "KEY" || w.Files["ca.crt"] != string(companyCA) || w.Files["config.json"] != "{}" || w.Kind != agentapi.Container {
		t.Fatalf("workload: %+v", w)
	}
	if _, ok := sv.Workload.Files["tls.crt"]; ok {
		t.Fatal("the declaration's files were changed")
	}

	// With the conductor's own CA, and a service that keeps restarting.
	_, _, _ = env.storePair("radius", "RCRT", "RKEY")
	rt.restartOnGet = "radius"
	err = run(conductor.Service{Name: conductor.SvcRadius, CA: conductor.HostsCA, Workload: agentapi.Workload{Name: "radius"}})
	if err == nil {
		t.Fatal("a restarting service should fail")
	}
	if w := rt.applied["radius"]; w.Files["ca.crt"] != env.hostsCAPEM() || w.Files["tls.crt"] != "RCRT" {
		t.Fatalf("radius: %+v", w)
	}
}

func mustCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir(), "Company CA")
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// recordingRuntime remembers the workloads it was given and can make one
// restart.
type recordingRuntime struct {
	logRuntime
	applied      map[string]agentapi.Workload
	restartOnGet string
}

func (r *recordingRuntime) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	r.mu.Lock()
	if r.applied == nil {
		r.applied = map[string]agentapi.Workload{}
	}
	r.applied[w.Name] = w
	r.w[w.Name] = agentapi.WorkloadStatus{Name: w.Name, Kind: w.Kind, State: agentapi.Running}
	r.mu.Unlock()
	return r.Get(ctx, w.Name)
}

func (r *recordingRuntime) Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	st, err := r.logRuntime.Get(ctx, name)
	if err == nil && name == r.restartOnGet {
		r.mu.Lock()
		st.Restarts++
		r.w[name] = st
		r.mu.Unlock()
	}
	return st, err
}
