package main

import (
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt"
)

func TestUnixStepInPlan(t *testing.T) {
	ids := map[string]plan.Step{}
	for _, st := range Steps(&Env{}) {
		ids[st.ID] = st
	}
	st, ok := ids["macochlinux"]
	if !ok {
		t.Fatal("the step macochlinux is missing")
	}
	for _, d := range st.DependsOn {
		if _, ok := ids[d]; !ok {
			t.Errorf("macochlinux depends on unknown step %s", d)
		}
	}
}

func TestUnixEnvironment(t *testing.T) {
	s := &conductor.Site{Domain: "exempel.se"}
	e := unixEnvironment(s, "The Company", true, true)
	if err := clientmgmt.ValidateEnvironment(e); err != nil {
		t.Fatal(err)
	}
	if e.Wifi.ServerName != "radius.exempel.se" || len(e.Shares) != 2 || e.Shares[0].URL != "smb://files.exempel.se/gemensam" {
		t.Errorf("%+v", e)
	}
	if e := unixEnvironment(s, "", false, false); e.Wifi != nil || len(e.Shares) != 0 || len(e.Links) == 0 {
		t.Errorf("without Wi-Fi and file server: %+v", e)
	}
	env := &Env{StateDir: t.TempDir()}
	env.Secrets, _ = openSecrets(env.StateDir)
	var err error
	if env.Hosts, err = hosts.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	d, err := env.signInDirectory(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientmgmt.ValidateEnvironment(clientapi.Environment{Directory: d}); err != nil || d.URL != "ldaps://ldap.exempel.se" || d.BindPassword == "" {
		t.Errorf("%+v %v", d, err)
	}
	cmd := installCommand("clients.exempel.se", "abc")
	if !strings.Contains(cmd, "http://clients.exempel.se/install.sh") || !strings.Contains(cmd, `echo "abc  ec.sh" | shasum -a 256 -c`) {
		t.Error(cmd)
	}
}
