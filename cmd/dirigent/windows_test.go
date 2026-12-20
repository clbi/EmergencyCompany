package main

import (
	"testing"

	"github.com/clbi/emergencycompany/internal/plan"
)

func TestNetbiosName(t *testing.T) {
	for in, want := range map[string]string{
		"exempel.se":                    "EXEMPEL",
		"bygg-och-maleri.se":            "BYGGOCHMALERI",
		"3d-tryck.se":                   "AD3DTRYCK",
		"enmycketlangtforetagsnamn.com": "ENMYCKETLANGTFO",
	} {
		if got := netbiosName(in); got != want {
			t.Errorf("%s: %s, vill ha %s", in, got, want)
		}
	}
}

func TestWindowsStepsInPlan(t *testing.T) {
	ids := map[string]plan.Step{}
	for _, st := range Steps(&Env{}) {
		ids[st.ID] = st
	}
	for _, id := range []string{"windows", "sambaad", "klienthantering", "windowsmedia", "windeploy", "windowsvm"} {
		st, ok := ids[id]
		if !ok {
			t.Fatalf("steget %s saknas", id)
		}
		for _, d := range st.DependsOn {
			if _, ok := ids[d]; !ok {
				t.Errorf("%s beror på okänt steg %s", id, d)
			}
		}
	}
	addr, err := planAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"deploy": "10.20.0.16", "ad": "10.20.0.17", "klient": "10.20.0.18"} {
		if got := addr.Services[n].String(); got != want {
			t.Errorf("%s: %s, vill ha %s", n, got, want)
		}
	}
}
