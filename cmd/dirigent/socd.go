package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/plan"
	socdsvc "github.com/clbi/emergencycompany/internal/services/socd"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/waf"
)

const socdPort = "6514"

// socdStep deploys socd and connects the conductor and all hosts, so that
// all servers log there (ADR 0004 and 0009).
func (env *Env) socdStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	pw, err := env.deploySocd(ctx, sc, s)
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcSOC)

	sc.Progress(0.5, "connecting the conductor")
	own, err := env.socdSettings(ctx, s, "dirigent")
	if err != nil {
		return err
	}
	if err := waitFor(ctx, 2*time.Minute, func() error { return dialSocd(ctx, own) }); err != nil {
		return withLog(ctx, s.Client, "socd", fmt.Errorf("socd is not responding on %s: %w", own.Address, err))
	}
	if env.Logs != nil {
		if err := env.Logs.Configure(own); err != nil {
			return err
		}
		if err := env.Logs.Flush(ctx); err != nil {
			return fmt.Errorf("the conductor's logs did not reach socd: %w", err)
		}
	}

	sc.Progress(0.7, "connecting the hosts")
	for _, h := range env.Hosts.List() {
		if err := env.hostLogging(ctx, s, h.Name); err != nil {
			return err
		}
	}

	// Only the administrators may see the password: it gives access to all
	// logs, past the group check in the sign-in service.
	if err := env.vaultPut(ctx, s, "tjanster/socd-password", vault.Entry{Title: "socd (logs and alerts): fallback password", Username: "password", Value: pw,
		URL: "https://" + s.Name(conductor.SvcSOC), Note: "Only for when the sign-in service is down. Otherwise sign in with your company account.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	// Before sign-in via the identity service it was shared with all staff.
	if err := env.vaultDelete(ctx, s, "delat/socd"); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Logs and alerts are at https://%s. Members of the group %s sign in with their account and passkey; a fallback password is in the vault under The services' passwords. The conductor and %d host(s) send their logs there, with the logs from all containers. Devices that can only do unencrypted syslog (access points, switches) send to %s port 514 (UDP).",
		s.Name(conductor.SvcSOC), conductor.AdminGroup, len(env.Hosts.List()), ip))
	return nil
}

// socdSettings is the log configuration for cn (the conductor or a host),
// with a client certificate from the company PKI.
func (env *Env) socdSettings(ctx context.Context, s *conductor.Site, cn string) (logging.Settings, error) {
	caPEM, _, err := env.companyCA()
	if err != nil {
		return logging.Settings{}, err
	}
	c, k, err := env.companyClientCert(ctx, s, "socd.klient."+cn, cn)
	return logging.Settings{Address: net.JoinHostPort(s.Svc(conductor.SvcSOC), socdPort), ServerName: s.Name(conductor.SvcSOC), CA: string(caPEM), Cert: c, Key: k}, err
}

// hostLogging lets the host send its logs, and the containers', to socd.
func (env *Env) hostLogging(ctx context.Context, s *conductor.Site, host string) error {
	hs, err := env.socdSettings(ctx, s, host)
	if err != nil {
		return err
	}
	c, err := env.Hosts.Client(host)
	if err != nil {
		return err
	}
	if err := c.SetLogging(ctx, agentapi.Logging{Address: hs.Address, ServerName: hs.ServerName, CA: hs.CA, Cert: hs.Cert, Key: hs.Key}); err != nil {
		return fmt.Errorf("the host %s: %w", host, err)
	}
	return nil
}

// dialSocd checks that socd answers and accepts the client certificate.
func dialSocd(ctx context.Context, st logging.Settings) error {
	tc, err := st.TLSConfig()
	if err != nil {
		return err
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tc}
	c, err := d.DialContext(ctx, "tcp", st.Address)
	if err != nil {
		return err
	}
	return c.Close()
}

// deploySocd starts socd on the site's host and gives its fallback password.
// The step for the web application firewall, which socd controls, calls it too.
func (env *Env) deploySocd(ctx context.Context, sc *plan.StepContext, s *conductor.Site) (string, error) {
	ip := s.Svc(conductor.SvcSOC)
	pw, err := env.Secrets.get("socd.webb", conductor.RandomSecret)
	if err != nil {
		return "", err
	}
	hash, err := env.Secrets.get("socd.webb.hash", func() (string, error) {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		return string(h), err
	})
	if err != nil {
		return "", err
	}
	sec, err := env.clientSecret("socd")
	if err != nil {
		return "", err
	}
	cfg := socdsvc.Config{
		Syslog: net.JoinHostPort(ip, socdPort),
		UDP:    net.JoinHostPort(ip, "514"),
		Web:    net.JoinHostPort(ip, "443"),
		Origin: "https://" + s.Name(conductor.SvcSOC),
		OIDC:   &socdsvc.OIDC{Issuer: s.Issuer(), ClientID: "socd", Groups: []string{conductor.AdminGroup}},
	}
	files := map[string]string{"web-password": hash + "\n", "oidc-secret": sec + "\n"}
	set, err := env.wafSettings(ctx)
	if err != nil {
		return "", err
	}
	if set.On() {
		token, err := env.wafToken(wafTokenSecret)
		if err != nil {
			return "", err
		}
		cfg.WAF, files["waf-token"] = "https://"+net.JoinHostPort(s.Name(conductor.SvcWAF), waf.AdminPort), token+"\n"
	}
	files["config.json"] = conductor.MustJSON(cfg)
	sc.Progress(0.2, "starting socd on "+ip)
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcSOC, What: "socd", CA: conductor.CompanyCA,
		Workload: agentapi.Workload{
			Name: "socd", Service: "socd", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcID, conductor.SvcWAF),
			Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.TCP(6514, 443), agentapi.UDP(514))},
			Files:   files,
		},
	}); err != nil {
		return "", err
	}
	return pw, nil
}
