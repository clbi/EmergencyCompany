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
)

const socdPort = "6514"

// socdStep deploys socd and connects the conductor and all hosts, so that
// all servers log there (ADR 0004 and 0009).
func (env *Env) socdStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcSOC)
	crt, key, err := env.companyCert(ctx, s, "socd", s.Name(conductor.SvcSOC), ip)
	if err != nil {
		return err
	}
	pw, err := env.Secrets.get("socd.webb", conductor.RandomSecret)
	if err != nil {
		return err
	}
	hash, err := env.Secrets.get("socd.webb.hash", func() (string, error) {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		return string(h), err
	})
	if err != nil {
		return err
	}
	cfg := socdsvc.Config{
		Syslog: net.JoinHostPort(ip, socdPort),
		UDP:    net.JoinHostPort(ip, "514"),
		Web:    net.JoinHostPort(ip, "443"),
		Origin: "https://" + s.Name(conductor.SvcSOC),
	}
	sc.Progress(0.2, "starting socd on "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "socd", Service: "socd", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.TCP(6514, 443), agentapi.UDP(514))},
		Files:   conductor.WithTLS(map[string]string{"config.json": conductor.MustJSON(cfg), "web-password": hash + "\n"}, crt, key, string(caPEM)),
	}); err != nil {
		return err
	}

	sc.Progress(0.5, "connecting the conductor")
	own, err := env.socdSettings(ctx, s, "dirigent")
	if err != nil {
		return err
	}
	if err := waitFor(ctx, 2*time.Minute, func() error { return dialSocd(ctx, own) }); err != nil {
		return withLog(ctx, s.Client, "socd", fmt.Errorf("socd is not responding on %s: %w", cfg.Syslog, err))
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

	if err := env.vaultPut(ctx, s, "delat/socd", vault.Entry{Title: "socd (logs and alerts)", Username: "password", Value: pw,
		URL: "https://" + s.Name(conductor.SvcSOC), Note: "Sign in once with the password and add a passkey under Passkeys.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Logs and alerts are at https://%s; the password is in the vault under \"socd (logs and alerts)\". The conductor and %d host(s) send their logs there, with the logs from all containers. Devices that can only do unencrypted syslog (access points, switches) send to %s port 514 (UDP).",
		s.Name(conductor.SvcSOC), len(env.Hosts.List()), ip))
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
