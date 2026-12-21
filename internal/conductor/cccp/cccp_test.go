package cccp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	cccpsvc "github.com/clbi/emergencycompany/internal/services/cccp"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

type fakeDeps struct {
	site     *conductor.Site
	deployed []agentapi.Workload
	vault    map[string]vault.Entry
	healthy  []string
	services []conductor.Service
}

func (f *fakeDeps) Site(context.Context, *plan.StepContext) (*conductor.Site, error) {
	return f.site, nil
}
func (f *fakeDeps) CompanyCA() ([]byte, error)              { return []byte("CA"), nil }
func (f *fakeDeps) Secret(name string) (string, error)      { return "secret-" + name, nil }
func (f *fakeDeps) ClientSecret(app string) (string, error) { return "client-" + app, nil }
func (f *fakeDeps) Deploy(_ context.Context, _ *plan.StepContext, _ *conductor.Site, w agentapi.Workload) error {
	f.deployed = append(f.deployed, w)
	return nil
}
func (f *fakeDeps) DeployService(_ context.Context, _ *plan.StepContext, s *conductor.Site, sv conductor.Service) error {
	f.services = append(f.services, sv)
	f.deployed = append(f.deployed, sv.Workload)
	f.healthy = append(f.healthy, sv.URL(s)+sv.Health)
	return nil
}
func (f *fakeDeps) VaultPut(_ context.Context, _ *conductor.Site, path string, e vault.Entry) error {
	f.vault[path] = e
	return nil
}
func (f *fakeDeps) Hosts() []string                             { return nil }
func (f *fakeDeps) HostClient(string) (*agentapi.Client, error) { return nil, nil }
func (f *fakeDeps) Image(string) string                         { return "" }

func TestStep(t *testing.T) {
	ap, err := conductor.PlanAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDeps{site: &conductor.Site{Domain: "contoso.se", Addr: ap}, vault: map[string]vault.Entry{}}
	c := &Capability{Deps: d}
	e, _ := plan.New([]plan.Step{{ID: "cccp", Run: c.Step}}, nil, nil)
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := e.Snapshot()[0]; st.State != plan.Done {
		t.Fatalf("%+v", st)
	}
	if len(d.deployed) != 2 || d.deployed[0].Name != DBWorkload || d.deployed[1].Name != "cccp" {
		t.Fatalf("deployed: %+v", d.deployed)
	}
	srv := d.deployed[1]
	if sv := d.services[0]; srv.Ports[0].HostIP != "10.20.0.21" || sv.Name != conductor.SvcCCCP || sv.CA != conductor.CompanyCA ||
		strings.Join(sv.CertNames(d.site), " ") != "cccp.contoso.se 10.20.0.21" {
		t.Fatalf("server: %+v", sv)
	}
	var cfg cccpsvc.Config
	if err := json.Unmarshal([]byte(srv.Files["config.json"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.EnrollmentToken != "secret-cccp.registrering" || cfg.OIDC.Issuer != "https://id.contoso.se" || !strings.Contains(cfg.Database, "@ec-cccp-db:5432") {
		t.Fatalf("config: %+v", cfg)
	}
	if d.vault["tjanster/cccp-fallback-account"].Value != "secret-cccp.admin" || len(d.healthy) != 1 || d.healthy[0] != "https://cccp.contoso.se/healthz" {
		t.Fatalf("vault %+v, health %v", d.vault, d.healthy)
	}
	if Redirect(d.site) != "https://cccp.contoso.se/auth/callback" {
		t.Fatal(Redirect(d.site))
	}
}
