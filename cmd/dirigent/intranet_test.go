package main

import (
	"context"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func TestIntranetConfig(t *testing.T) {
	env, _, _, _ := remainingEnv(t)
	secs, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.Secrets = secs
	ap, _ := conductor.PlanAddresses("10.20.0.0/24")
	s := &conductor.Site{Company: "Contoso AB", Domain: "contoso.se", Addr: ap}
	cfg, err := env.intranetConfig(s, "Contoso")
	if err != nil {
		t.Fatal(err)
	}
	g := cfg.Guide
	if cfg.Listen != "10.20.0.23:443" || cfg.OIDC.RedirectURL != "https://intranet.contoso.se/oidc/callback" ||
		g.Chat != "https://chatt.contoso.se" || g.FileServer != "filer.contoso.se" || g.WiFi != "Contoso" || g.Microsoft365 {
		t.Fatalf("%+v", cfg)
	}
	// The directory knows the account by the hash of the same password.
	if ok, _ := ldap.VerifyPassword(secs.value("ldap.intranet.hash"), cfg.Directory.BindPassword); !ok ||
		cfg.Directory.BindDN != "cn=intranet,ou=services,dc=contoso,dc=se" || cfg.Directory.URL != "ldaps://10.20.0.1:636" {
		t.Fatalf("directory: %+v", cfg.Directory)
	}
}

// siteOn gives the client and address of another host and leaves the site alone.
func TestSiteOn(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hoststest.Pair(t, reg, "router", &logRuntime{w: map[string]agentapi.WorkloadStatus{}}, nil)
	hoststest.Pair(t, reg, "vard2", &logRuntime{w: map[string]agentapi.WorkloadStatus{"idp": {Name: "idp"}}}, nil)
	env := &Env{Hosts: reg}
	c, _ := reg.Client("router")
	s := &conductor.Site{Host: "router", RouterHost: "router", Client: c}
	if got, err := env.siteOn(context.Background(), s, "router"); err != nil || got != s {
		t.Fatalf("the same host: %v %v", got, err)
	}
	got, err := env.siteOn(context.Background(), s, "vard2")
	if err != nil {
		t.Fatal(err)
	}
	list, err := got.Client.List(context.Background())
	if err != nil || got.Host != "vard2" || got.HostIP == "" || !hasWorkload(list, "idp") || s.Host != "router" {
		t.Fatalf("%+v %v %v", got, list, err)
	}
	if _, err := env.siteOn(context.Background(), s, "gone"); err == nil {
		t.Fatal("an unknown host was accepted")
	}
}
