package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/apps/mattermost"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/plan"
	cccpsvc "github.com/clbi/emergencycompany/internal/services/cccp"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// CCCP-serverns databas: samma PostgreSQL-avbild som chatten, i en egen
// container på podman-nätet ec.
const (
	cccpDB      = "cccp-db"
	postgresUID = 70
)

// cccpRedirect är CCCP-serverns återhoppsadress i identitetstjänsten.
func cccpRedirect(s *site) string { return "https://" + s.name("cccp") + "/auth/callback" }

// cccpStep driftsätter CCCP-servern på cccp.<domän> och låter dirigenten och
// alla värdar skicka sina CCCP-rapporter dit (ADR 0017). Klienterna får
// inställningarna från klienthanteringen.
func (env *Env) cccpStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.svc("cccp")
	crt, key, err := env.companyCert(ctx, s, "cccp", s.name("cccp"), ip)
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
		BaseURL:         "https://" + s.name("cccp"),
		Database:        fmt.Sprintf("postgres://cccp:%s@ec-%s:5432/cccp?sslmode=disable&connect_timeout=10", dbpw, cccpDB),
		EnrollmentToken: token,
		AdminPassword:   adminpw,
		OIDC: &cccpsvc.OIDC{Issuer: s.issuer(), ClientID: "cccp", ClientSecret: sec,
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
		Name: "cccp", Kind: agentapi.Container, Service: "cccp", Network: "ec", Data: true, Hosts: s.hosts("id"),
		Ports: []agentapi.Port{{HostIP: ip, Host: 443, Container: 8443}},
		Files: map[string]string{"config.json": mustJSON(cfg), "tls.crt": crt, "tls.key": key, "ca.crt": string(caPEM)},
	}); err != nil {
		return err
	}
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	sc.Progress(0.5, "waiting for the CCCP server to respond")
	if err := waitFor(ctx, 3*time.Minute, func() error {
		resp, err := hc.Get("https://" + s.name("cccp") + "/healthz")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}); err != nil {
		return withLog(ctx, s.Client, "cccp", fmt.Errorf("the CCCP server is not responding: %w", err))
	}
	if err := env.vaultPut(ctx, s, "delat/cccp", vault.Entry{Title: "CCCP-servern (reservkonto)", Username: "admin", Value: adminpw,
		URL: "https://" + s.name("cccp"), Note: "Logga in med passkey via inloggningstjänsten (gruppen " + adminGroup + "). Kontot admin är en reserv om inloggningstjänsten inte fungerar.",
		Updated: time.Now().UTC(), UpdatedBy: "dirigenten"}); err != nil {
		return err
	}

	sc.Progress(0.7, "the conductor and the hosts are sending their reports")
	set := env.cccpSettings(s, string(caPEM), token)
	var failed []string
	if env.CCCP != nil {
		if err := env.CCCP.Configure(set); err != nil {
			failed = append(failed, "dirigenten: "+err.Error())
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
		s.name("cccp"), adminGroup, len(env.Hosts.List())))
	return nil
}

// cccpToken är CCCP-serverns registreringstoken.
func (env *Env) cccpToken() (string, error) {
	return env.Secrets.get("cccp.registrering", randomSecret)
}

// cccpSettings är inställningarna för dirigenten och värdarna. Deras egen DNS
// känner inte till företagets domän, så de får också serverns adress.
func (env *Env) cccpSettings(s *site, caPEM, token string) cccpscan.Settings {
	return cccpscan.Settings{Server: "https://" + s.name("cccp"), Token: token, CA: caPEM, Address: s.svc("cccp")}
}

// hostCCCP låter värden granska sig själv och skicka rapporten till
// CCCP-servern.
func (env *Env) hostCCCP(ctx context.Context, s *site, host string) error {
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
