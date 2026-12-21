package main

import (
	"context"
	"fmt"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/apps/mattermost"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	cccpsvc "github.com/clbi/emergencycompany/internal/services/cccp"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// The CCCP server's database: the same PostgreSQL image as the chat, in its own
// container on the podman network ec.
const (
	cccpDB      = "cccp-db"
	postgresUID = 70
)

// cccpRedirect is the CCCP server's redirect address in the identity service.
func cccpRedirect(s *conductor.Site) string {
	return "https://" + s.Name(conductor.SvcCCCP) + "/auth/callback"
}

// cccpStep deploys the CCCP server on cccp.<domain> and lets the conductor and
// all hosts send their CCCP reports there (ADR 0017). The clients get
// the settings from client management.
func (env *Env) cccpStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcCCCP)
	crt, key, err := env.companyCert(ctx, s, "cccp", s.Name(conductor.SvcCCCP), ip)
	if err != nil {
		return err
	}
	dbpw, err := env.Secrets.get("cccp.databas", randomSecret)
	if err != nil {
		return err
	}
	token, err := env.cccpToken()
	if err != nil {
		return err
	}
	adminpw, err := env.Secrets.get("cccp.admin", randomSecret)
	if err != nil {
		return err
	}
	sec, err := env.clientSecret("cccp")
	if err != nil {
		return err
	}
	cfg := cccpsvc.Config{
		Listen:          ":8443",
		BaseURL:         "https://" + s.Name(conductor.SvcCCCP),
		Database:        fmt.Sprintf("postgres://cccp:%s@ec-%s:5432/cccp?sslmode=disable&connect_timeout=10", dbpw, cccpDB),
		EnrollmentToken: token,
		AdminPassword:   adminpw,
		OIDC: &cccpsvc.OIDC{Issuer: s.Issuer(), ClientID: "cccp", ClientSecret: sec,
			AdminGroups: []string{adminGroup}},
	}
	img := env.Images["postgres"]
	if img == "" {
		img = mattermost.DefaultDBImage
	}
	sc.Progress(0.1, "starting the CCCP server database")
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: cccpDB, Kind: agentapi.Container, Image: img, Network: "ec", Data: true, Owner: postgresUID,
		Env: map[string]string{"POSTGRES_USER": "cccp", "POSTGRES_PASSWORD": dbpw, "POSTGRES_DB": "cccp", "PGDATA": "/data/pgdata"},
	}); err != nil {
		return err
	}
	sc.Progress(0.3, "starting the CCCP server on "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "cccp", Kind: agentapi.Container, Service: "cccp", Network: "ec", Data: true, Hosts: s.Hosts(conductor.SvcID),
		Ports: []agentapi.Port{{HostIP: ip, Host: 443, Container: 8443}},
		Files: withTLS(map[string]string{"config.json": mustJSON(cfg)}, crt, key, string(caPEM)),
	}); err != nil {
		return err
	}
	sc.Progress(0.5, "waiting for the CCCP server to respond")
	if _, err := env.waitHealthy(ctx, s, "cccp", "the CCCP server", "https://"+s.Name(conductor.SvcCCCP)+"/healthz", 3*time.Minute); err != nil {
		return err
	}
	if err := env.vaultPut(ctx, s, "delat/cccp", vault.Entry{Title: "CCCP server (fallback account)", Username: "admin", Value: adminpw,
		URL: "https://" + s.Name(conductor.SvcCCCP), Note: "Sign in with a passkey via the sign-in service (group " + adminGroup + "). The account admin is a fallback if the sign-in service does not work.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}

	sc.Progress(0.7, "the conductor and the hosts are sending their reports")
	set := env.cccpSettings(s, string(caPEM), token)
	var failed []string
	if env.CCCP != nil {
		if err := env.CCCP.Configure(set); err != nil {
			failed = append(failed, "conductor: "+err.Error())
		}
	}
	for _, h := range env.Hosts.List() {
		if err := env.hostCCCP(ctx, s, h.Name); err != nil {
			failed = append(failed, err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("the CCCP server is running, but not all machines could be connected: %v", failed)
	}
	sc.Progress(1, fmt.Sprintf("the CCCP server is running at https://%s; sign in with a passkey (the group %s). The conductor and %d host(s) audit themselves every day and send the report and SBOM there. The clients do the same through client management.",
		s.Name(conductor.SvcCCCP), adminGroup, len(env.Hosts.List())))
	return nil
}

// cccpToken is the CCCP server's registration token.
func (env *Env) cccpToken() (string, error) {
	return env.Secrets.get("cccp.registrering", randomSecret)
}

// cccpSettings are the settings for the conductor and the hosts. Their own DNS
// does not know the company's domain, so they also get the server's address.
func (env *Env) cccpSettings(s *conductor.Site, caPEM, token string) cccpscan.Settings {
	return cccpscan.Settings{Server: "https://" + s.Name(conductor.SvcCCCP), Token: token, CA: caPEM, Address: s.Svc(conductor.SvcCCCP)}
}

// hostCCCP lets the host audit itself and send the report to the
// CCCP server.
func (env *Env) hostCCCP(ctx context.Context, s *conductor.Site, host string) error {
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	token, err := env.cccpToken()
	if err != nil {
		return err
	}
	c, err := env.Hosts.Client(host)
	if err != nil {
		return err
	}
	set := env.cccpSettings(s, string(caPEM), token)
	if err := c.SetCCCP(ctx, agentapi.CCCP{Server: set.Server, Token: set.Token, CA: set.CA, Address: set.Address}); err != nil {
		return fmt.Errorf("the host %s: %w", host, err)
	}
	return nil
}
