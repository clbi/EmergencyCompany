package main

import (
	"context"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

// capabilityDeps gives the capabilities in internal/conductor what they need
// from the conductor (issue #176).
type capabilityDeps struct{ env *Env }

func (d capabilityDeps) Site(ctx context.Context, sc *plan.StepContext) (*conductor.Site, error) {
	return d.env.site(ctx, sc, true)
}

func (d capabilityDeps) CompanyCA() ([]byte, error) {
	b, _, err := d.env.companyCA()
	return b, err
}

func (d capabilityDeps) CompanyCert(ctx context.Context, s *conductor.Site, name string, names ...string) (string, string, error) {
	return d.env.companyCert(ctx, s, name, names...)
}

func (d capabilityDeps) Secret(name string) (string, error) {
	return d.env.Secrets.get(name, conductor.RandomSecret)
}

func (d capabilityDeps) ClientSecret(app string) (string, error) { return d.env.clientSecret(app) }

func (d capabilityDeps) Deploy(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) error {
	return d.env.deployOnly(ctx, sc, s, w)
}

func (d capabilityDeps) WaitHealthy(ctx context.Context, s *conductor.Site, workload, what, url string, limit time.Duration) error {
	_, err := d.env.waitHealthy(ctx, s, workload, what, url, limit)
	return err
}

func (d capabilityDeps) VaultPut(ctx context.Context, s *conductor.Site, path string, e vault.Entry) error {
	return d.env.vaultPut(ctx, s, path, e)
}

func (d capabilityDeps) Hosts() []string {
	var out []string
	for _, h := range d.env.Hosts.List() {
		out = append(out, h.Name)
	}
	return out
}

func (d capabilityDeps) HostClient(name string) (*agentapi.Client, error) {
	return d.env.Hosts.Client(name)
}

func (d capabilityDeps) Image(name string) string { return d.env.Images[name] }

func (d capabilityDeps) SecretValue(name string) string { return d.env.Secrets.value(name) }

func (d capabilityDeps) SetSecret(name, value string) (string, error) {
	return d.env.Secrets.set(name, value)
}

func (d capabilityDeps) CompanyClient(s *conductor.Site) (*http.Client, error) {
	return d.env.companyClient(s)
}

func (d capabilityDeps) UpdateDNS(ctx context.Context, sc *plan.StepContext) error {
	return d.env.dns(ctx, sc)
}

func (d capabilityDeps) Directory() (useradmin.Directory, error) { return d.env.Katalog.Directory() }
