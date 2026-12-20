package main

import (
	"net/netip"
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

func TestLDAPWithSambaAD(t *testing.T) {
	sec, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Secrets: sec}
	s := &site{HostIP: "10.20.0.2", Addr: addressPlan{Router: netip.MustParseAddr("10.20.0.1")}}
	if p, tl := env.ldapListen(s); p != "" || tl != "" || len(env.ldapSyncClients()) != 1 {
		t.Fatalf("utan Samba AD: %q %q %v", p, tl, env.ldapSyncClients())
	}
	if _, err := sec.set(secretSambaActive, "1"); err != nil {
		t.Fatal(err)
	}
	// Samba AD har 389 och 636 på sin egen adress, så katalogen får inte
	// lyssna på alla adresser.
	p, tl := env.ldapListen(s)
	if p != "127.0.0.1:389,10.20.0.1:389,10.20.0.2:389" || tl != "127.0.0.1:636,10.20.0.1:636,10.20.0.2:636" {
		t.Fatalf("%q %q", p, tl)
	}
	// Synkklienten är samma namn som Samba AD:s klientcertifikat.
	if c := env.ldapSyncClients(); len(c) != 2 || c[1] != sambaSyncCert {
		t.Fatalf("%v", c)
	}
}

// Steg som skriver i valvet måste vänta på det; annars hinner de före när
// planen körs och får "connection refused" (hittat med image/e2e).
func TestVaultWritersWaitForVault(t *testing.T) {
	steps := map[string]plan.Step{}
	for _, st := range Steps(&Env{}) {
		steps[st.ID] = st
	}
	var after func(id string, seen map[string]bool) bool
	after = func(id string, seen map[string]bool) bool {
		if id == "valv" {
			return true
		}
		if seen[id] {
			return false
		}
		seen[id] = true
		for _, d := range steps[id].DependsOn {
			if after(d, seen) {
				return true
			}
		}
		return false
	}
	for _, id := range []string{"radius", "socd", "sambaad", "windeploy", "m365anvandare"} {
		if _, ok := steps[id]; !ok {
			t.Fatalf("steget %s saknas", id)
		}
		if !after(id, map[string]bool{}) {
			t.Errorf("%s skriver i valvet men väntar inte på steget valv", id)
		}
	}
}
