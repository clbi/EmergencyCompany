package cccp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
}

func (f *fakeDeps) Site(context.Context, *plan.StepContext) (*conductor.Site, error) {
	return f.site, nil
}
func (f *fakeDeps) CompanyCA() ([]byte, error) { return []byte("CA"), nil }
func (f *fakeDeps) CompanyCert(_ context.Context, _ *conductor.Site, name string, _ ...string) (string, string, error) {
	return "crt-" + name, "key-" + name, nil
}
func (f *fakeDeps) Secret(name string) (string, error)      { return "secret-" + name, nil }
func (f *fakeDeps) ClientSecret(app string) (string, error) { return "client-" + app, nil }
func (f *fakeDeps) Deploy(_ context.Context, _ *plan.StepContext, _ *conductor.Site, w agentapi.Workload) error {
	f.deployed = append(f.deployed, w)
	return nil
}
func (f *fakeDeps) WaitHealthy(_ context.Context, _ *conductor.Site, _, _, url string, _ time.Duration) error {
	f.healthy = append(f.healthy, url)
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
	if srv.Ports[0].HostIP != "10.20.0.21" || srv.Files["tls.crt"] != "crt-cccp" || srv.Files["ca.crt"] != "CA" {
		t.Fatalf("server: %+v", srv)
	}
	var cfg cccpsvc.Config
	if err := json.Unmarshal([]byte(srv.Files["config.json"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.EnrollmentToken != "secret-cccp.registrering" || cfg.OIDC.Issuer != "https://id.contoso.se" || !strings.Contains(cfg.Database, "@ec-cccp-db:5432") {
		t.Fatalf("config: %+v", cfg)
	}
	if d.vault["delat/cccp"].Value != "secret-cccp.admin" || len(d.healthy) != 1 || d.healthy[0] != "https://cccp.contoso.se/healthz" {
		t.Fatalf("vault %+v, health %v", d.vault, d.healthy)
	}
	if Redirect(d.site) != "https://cccp.contoso.se/auth/callback" {
		t.Fatal(Redirect(d.site))
	}
}
