package main

import (
	"context"
	"maps"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
)

// deployService deploys a company service: it issues the service's
// certificate from the company's PKI, adds the TLS files, starts the workload
// on the site's host, checks that it keeps running and waits until it
// answers on its health path. The client it returns reaches the company's
// services through the company CA.
func (env *Env) deployService(ctx context.Context, sc *plan.StepContext, s *conductor.Site, sv conductor.Service) (*http.Client, error) {
	name := sv.CertName
	if name == "" {
		name = sv.Workload.Name
	}
	crt, key, err := env.companyCert(ctx, s, name, sv.CertNames(s)...)
	if err != nil {
		return nil, err
	}
	var ca string
	switch sv.CA {
	case conductor.CompanyCA:
		b, _, err := env.companyCA()
		if err != nil {
			return nil, err
		}
		ca = string(b)
	case conductor.HostsCA:
		ca = env.hostsCAPEM()
	}
	w := sv.Workload
	files := map[string]string{}
	maps.Copy(files, w.Files)
	w.Files = conductor.WithTLS(files, crt, key, ca)
	if err := env.deployOnly(ctx, sc, s, w); err != nil {
		return nil, err
	}
	if sv.Health == "" {
		return env.companyClient(s)
	}
	wait := sv.HealthWait
	if wait == 0 {
		wait = time.Minute
	}
	return env.waitHealthy(ctx, s, w.Name, sv.What, sv.URL(s)+sv.Health, wait)
}
