package main

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/intranet"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// intranetStep deploys the staff's start page: a guide to the services and
// the contact list from the directory (ADR 0027).
func (env *Env) intranetStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	// Usually the sign-in service's step has added the account already; an
	// environment from before the intranet gets it here.
	if _, err := env.ldapAccount("intranet"); err != nil {
		return err
	}
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	ssid := strings.TrimSpace(env.savedAnswer("wifi.ssid"))
	if ssid == noWifi {
		ssid = ""
	}
	if err := env.deployIntranet(ctx, sc, s, ssid); err != nil {
		return err
	}
	env.Documents.sync()
	sc.Progress(1, fmt.Sprintf("the intranet is running at https://%s. Everyone in the directory can sign in and find the services and the contact list there. Fill in phone numbers and roles under Users.",
		s.Name(conductor.SvcIntranet)))
	return nil
}

// deployIntranet starts the intranet, or restarts it when what it tells about
// the services has changed.
func (env *Env) deployIntranet(ctx context.Context, sc *plan.StepContext, s *conductor.Site, ssid string) error {
	// The step for Mac and Linux calls this too, so the intranet's own host
	// may not be the one that step runs on.
	s, err := env.siteOn(ctx, s, env.placementOf(ctx, s.RouterHost)["intranet"])
	if err != nil {
		return err
	}
	cfg, err := env.intranetConfig(s, ssid)
	if err != nil {
		return err
	}
	sc.Progress(0.2, "starting the intranet on https://"+s.Name(conductor.SvcIntranet))
	_, err = env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcIntranet, What: "the intranet", CA: conductor.CompanyCA, Health: "/healthz",
		Workload: agentapi.Workload{
			Name: "intranet", Service: "intranet", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcID),
			Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443, 7444)},
			Files:   map[string]string{"config.json": conductor.MustJSON(cfg), "directory-ca.crt": env.hostsCAPEM()},
		},
	})
	return err
}

func (env *Env) intranetConfig(s *conductor.Site, ssid string) (intranet.Config, error) {
	pw, err := env.ldapAccount("intranet")
	if err != nil {
		return intranet.Config{}, err
	}
	sec, err := env.clientSecret("intranet")
	if err != nil {
		return intranet.Config{}, err
	}
	web := func(n conductor.ServiceName) string { return "https://" + s.Name(n) }
	base := ldap.BaseDN(s.Domain)
	cfg := intranet.Config{
		Listen: net.JoinHostPort(s.Svc(conductor.SvcIntranet), "443"),
		Admin:  net.JoinHostPort(s.Svc(conductor.SvcIntranet), intranetAdminPort),
		OIDC: &oidcclient.Config{Issuer: s.Issuer(), ClientID: "intranet", ClientSecret: sec,
			RedirectURL: web(conductor.SvcIntranet) + "/oidc/callback", Scopes: []string{"profile", "groups"}},
		AdminGroups: []string{conductor.AdminGroup},
		Directory: intranet.LDAPConfig{URL: "ldaps://" + net.JoinHostPort(s.Addr.Router.String(), "636"), BaseDN: base,
			BindDN: ldap.ServiceDN(base, "intranet"), BindPassword: pw},
		Guide: intranet.Guide{
			Company: s.Company, SignIn: s.Issuer(), Chat: web(conductor.SvcChat), Vault: web(conductor.SvcVault), VPN: web(conductor.SvcVPN),
			FileServer: s.Name(conductor.SvcFiles), Devices: "http://" + s.Name(conductor.SvcClients),
			WiFi: ssid, WiFiServer: s.Name(conductor.SvcRadius),
			Microsoft365: env.M365 != nil && env.M365.Store != nil && env.M365.Store.Get().Enabled,
		},
	}
	if env.mailOn() {
		cfg.Guide.Mail, cfg.Guide.MailServer = web(conductor.SvcMail), s.Name(conductor.SvcMail)
	}
	return cfg, nil
}
