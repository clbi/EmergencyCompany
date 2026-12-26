package main

import (
	"context"
	"fmt"
	"net"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/chat"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// chatStep deploys the company's own chat (ADR 0041). People and groups come
// from the directory, so there is nothing to set up in it.
func (env *Env) chatStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	cfg, err := env.chatConfig(s)
	if err != nil {
		return err
	}
	// Usually the sign-in service's step has added the account already.
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(0.3, "starting the chat on https://"+s.Name(conductor.SvcChat))
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcChat, What: "the chat", CA: conductor.CompanyCA, Health: "/healthz",
		Workload: agentapi.Workload{
			Name: "chat", Service: "chat", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcID),
			Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443)},
			Files:   map[string]string{"config.json": conductor.MustJSON(cfg), "directory-ca.crt": env.hostsCAPEM()},
		},
	}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("the chat is running at https://%s. Everyone in the directory can sign in, and each group has a channel. Members of %s are its administrators.",
		s.Name(conductor.SvcChat), conductor.AdminGroup))
	return nil
}

func (env *Env) chatConfig(s *conductor.Site) (chat.Config, error) {
	pw, err := env.ldapAccount("chat")
	if err != nil {
		return chat.Config{}, err
	}
	sec, err := env.clientSecret("chat")
	if err != nil {
		return chat.Config{}, err
	}
	base := ldap.BaseDN(s.Domain)
	return chat.Config{
		Listen: net.JoinHostPort(s.Svc(conductor.SvcChat), "443"), Company: s.Company, AdminGroup: conductor.AdminGroup,
		OIDC: &oidcclient.Config{Issuer: s.Issuer(), ClientID: "chat", ClientSecret: sec,
			RedirectURL: "https://" + s.Name(conductor.SvcChat) + "/oidc/callback", Scopes: []string{"profile", "groups"}},
		Directory: chat.LDAPConfig{URL: "ldaps://" + net.JoinHostPort(s.Addr.Router.String(), "636"), BaseDN: base,
			BindDN: ldap.ServiceDN(base, "chat"), BindPassword: pw},
	}, nil
}
