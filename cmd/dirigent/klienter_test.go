package main

import (
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/klient"
)

func TestUnixStepInPlan(t *testing.T) {
	ids := map[string]plan.Step{}
	for _, st := range Steps(&Env{}) {
		ids[st.ID] = st
	}
	st, ok := ids["macochlinux"]
	if !ok {
		t.Fatal("steget macochlinux saknas")
	}
	for _, d := range st.DependsOn {
		if _, ok := ids[d]; !ok {
			t.Errorf("macochlinux beror på okänt steg %s", d)
		}
	}
}

func TestUnixEnvironment(t *testing.T) {
	s := &site{Domain: "exempel.se"}
	e := unixEnvironment(s, "Företaget", true)
	if err := klient.ValidateEnvironment(e); err != nil {
		t.Fatal(err)
	}
	if e.Wifi.ServerName != "radius.exempel.se" || len(e.Shares) != 2 || e.Shares[0].URL != "smb://filer.exempel.se/gemensam" {
		t.Errorf("%+v", e)
	}
	if e := unixEnvironment(s, "", false); e.Wifi != nil || len(e.Shares) != 0 || len(e.Links) == 0 {
		t.Errorf("utan Wi-Fi och filserver: %+v", e)
	}
	cmd := installCommand("klient.exempel.se", "abc")
	if !strings.Contains(cmd, "http://klient.exempel.se/install.sh") || !strings.Contains(cmd, `echo "abc  ec.sh" | shasum -a 256 -c`) {
		t.Error(cmd)
	}
}
