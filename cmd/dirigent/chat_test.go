package main

import (
	"testing"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/services/chat"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func TestChatConfig(t *testing.T) {
	env, _, _, _ := remainingEnv(t)
	secs, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.Secrets = secs
	ap, _ := conductor.PlanAddresses("10.20.0.0/24")
	cfg, err := env.chatConfig(&conductor.Site{Company: "Contoso AB", Domain: "contoso.se", Addr: ap})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "10.20.0.11:443" || cfg.Company != "Contoso AB" || cfg.AdminGroup != conductor.AdminGroup ||
		cfg.OIDC.Issuer != "https://id.contoso.se" || cfg.OIDC.RedirectURL != "https://chatt.contoso.se/oidc/callback" ||
		cfg.OIDC.ClientSecret != secs.value("oidc.chat") {
		t.Fatalf("%+v %+v", cfg, cfg.OIDC)
	}
	// The directory knows the account by the hash of the same password.
	if ok, _ := ldap.VerifyPassword(secs.value("ldap.chat.hash"), cfg.Directory.BindPassword); !ok ||
		cfg.Directory.BindDN != "cn=chat,ou=services,dc=contoso,dc=se" || cfg.Directory.URL != "ldaps://10.20.0.1:636" {
		t.Fatalf("directory: %+v", cfg.Directory)
	}
}

// The workload runs the service that is registered in ec-svc.
func TestChatServiceName(t *testing.T) {
	if m, ok := movableNamed("chatt"); !ok || len(m.workloads) != 1 || m.workloads[0] != chat.Service.Name {
		t.Fatalf("%+v", m)
	}
}
