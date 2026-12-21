// Package cccp is the conductor's CCCP capability (ADR 0017): it deploys the
// CCCP server on cccp.<domain> and lets the conductor and all hosts send their
// CCCP reports there. The clients get the settings from client management.
package cccp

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
	DBWorkload  = "cccp-db"
	postgresUID = 70
)

// Deps is what the capability needs from the conductor.
type Deps interface {
	// Site is the site the step deploys on, with the network cards.
	Site(ctx context.Context, sc *plan.StepContext) (*conductor.Site, error)
	// CompanyCA is the company's CA in PEM.
	CompanyCA() ([]byte, error)
	// CompanyCert issues a certificate from the company's CA.
	CompanyCert(ctx context.Context, s *conductor.Site, name string, names ...string) (crt, key string, err error)
	// Secret gives the conductor's secret with the name, made at random the first time.
	Secret(name string) (string, error)
	// ClientSecret is an app's secret in the sign-in service.
	ClientSecret(app string) (string, error)
	// Deploy starts a workload and checks that it keeps running.
	Deploy(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) error
	// WaitHealthy waits until url answers 200 OK.
	WaitHealthy(ctx context.Context, s *conductor.Site, workload, what, url string, limit time.Duration) error
	// VaultPut puts an entry in the vault.
	VaultPut(ctx context.Context, s *conductor.Site, path string, e vault.Entry) error
	// Hosts are the paired hosts' names, and HostClient the API of one.
	Hosts() []string
	HostClient(name string) (*agentapi.Client, error)
	// Image overrides a default image, for example "postgres"; empty for the default.
	Image(name string) string
}

// Capability is the CCCP capability.
type Capability struct {
	Deps Deps
	// Local is the conductor's own CCCP audit, or nil.
	Local *cccpscan.Runner
}

// Redirect is the CCCP server's redirect address in the identity service.
func Redirect(s *conductor.Site) string {
	return "https://" + s.Name(conductor.SvcCCCP) + "/auth/callback"
}

// Token is the CCCP server's registration token.
func (c *Capability) Token() (string, error) { return c.Deps.Secret("cccp.registrering") }

// Step deploys the CCCP server and connects the conductor and the hosts.
func (c *Capability) Step(ctx context.Context, sc *plan.StepContext) error {
	d := c.Deps
	s, err := d.Site(ctx, sc)
	if err != nil {
		return err
	}
	caPEM, err := d.CompanyCA()
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcCCCP)
	crt, key, err := d.CompanyCert(ctx, s, "cccp", s.Name(conductor.SvcCCCP), ip)
	if err != nil {
		return err
	}
	dbpw, err := d.Secret("cccp.databas")
	if err != nil {
		return err
	}
	token, err := c.Token()
	if err != nil {
		return err
	}
	adminpw, err := d.Secret("cccp.admin")
	if err != nil {
		return err
	}
	sec, err := d.ClientSecret("cccp")
	if err != nil {
		return err
	}
	cfg := cccpsvc.Config{
		Listen:          ":8443",
		BaseURL:         "https://" + s.Name(conductor.SvcCCCP),
		Database:        fmt.Sprintf("postgres://cccp:%s@ec-%s:5432/cccp?sslmode=disable&connect_timeout=10", dbpw, DBWorkload),
		EnrollmentToken: token,
		AdminPassword:   adminpw,
		OIDC: &cccpsvc.OIDC{Issuer: s.Issuer(), ClientID: "cccp", ClientSecret: sec,
			AdminGroups: []string{conductor.AdminGroup}},
	}
	img := d.Image("postgres")
	if img == "" {
		img = mattermost.DefaultDBImage
	}
	sc.Progress(0.1, "starting the CCCP server database")
	if err := d.Deploy(ctx, sc, s, agentapi.Workload{
		Name: DBWorkload, Kind: agentapi.Container, Image: img, Network: "ec", Data: true, Owner: postgresUID,
		Env: map[string]string{"POSTGRES_USER": "cccp", "POSTGRES_PASSWORD": dbpw, "POSTGRES_DB": "cccp", "PGDATA": "/data/pgdata"},
	}); err != nil {
		return err
	}
	sc.Progress(0.3, "starting the CCCP server on "+ip)
	if err := d.Deploy(ctx, sc, s, agentapi.Workload{
		Name: "cccp", Kind: agentapi.Container, Service: "cccp", Network: "ec", Data: true, Hosts: s.Hosts(conductor.SvcID),
		Ports: []agentapi.Port{{HostIP: ip, Host: 443, Container: 8443}},
		Files: conductor.WithTLS(map[string]string{"config.json": conductor.MustJSON(cfg)}, crt, key, string(caPEM)),
	}); err != nil {
		return err
	}
	sc.Progress(0.5, "waiting for the CCCP server to respond")
	if err := d.WaitHealthy(ctx, s, "cccp", "the CCCP server", "https://"+s.Name(conductor.SvcCCCP)+"/healthz", 3*time.Minute); err != nil {
		return err
	}
	if err := d.VaultPut(ctx, s, "delat/cccp", vault.Entry{Title: "CCCP server (fallback account)", Username: "admin", Value: adminpw,
		URL: "https://" + s.Name(conductor.SvcCCCP), Note: "Sign in with a passkey via the sign-in service (group " + conductor.AdminGroup + "). The account admin is a fallback if the sign-in service does not work.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	sc.Progress(0.7, "the conductor and the hosts are sending their reports")
	var failed []string
	if c.Local != nil {
		if err := c.Local.Configure(settings(s, string(caPEM), token)); err != nil {
			failed = append(failed, "conductor: "+err.Error())
		}
	}
	hosts := d.Hosts()
	for _, h := range hosts {
		if err := c.ConnectHost(ctx, s, h); err != nil {
			failed = append(failed, err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("the CCCP server is running, but not all machines could be connected: %v", failed)
	}
	sc.Progress(1, fmt.Sprintf("the CCCP server is running at https://%s; sign in with a passkey (the group %s). The conductor and %d host(s) audit themselves every day and send the report and SBOM there. The clients do the same through client management.",
		s.Name(conductor.SvcCCCP), conductor.AdminGroup, len(hosts)))
	return nil
}

// settings are the settings for the conductor and the hosts. Their own DNS
// does not know the company's domain, so they also get the server's address.
func settings(s *conductor.Site, caPEM, token string) cccpscan.Settings {
	return cccpscan.Settings{Server: "https://" + s.Name(conductor.SvcCCCP), Token: token, CA: caPEM, Address: s.Svc(conductor.SvcCCCP)}
}

// ConnectHost lets the host audit itself and send the report to the CCCP server.
func (c *Capability) ConnectHost(ctx context.Context, s *conductor.Site, host string) error {
	caPEM, err := c.Deps.CompanyCA()
	if err != nil {
		return err
	}
	token, err := c.Token()
	if err != nil {
		return err
	}
	hc, err := c.Deps.HostClient(host)
	if err != nil {
		return err
	}
	set := settings(s, string(caPEM), token)
	if err := hc.SetCCCP(ctx, agentapi.CCCP{Server: set.Server, Token: set.Token, CA: set.CA, Address: set.Address}); err != nil {
		return fmt.Errorf("the host %s: %w", host, err)
	}
	return nil
}
