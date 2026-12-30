package main

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/ubuntuautoinstall"
	"github.com/clbi/emergencycompany/internal/winunattend"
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
	for _, id := range []string{"windows", "sambaad", "klienthantering", "windowsmedia", "ubuntumedia", "windeploy", "windowsvm"} {
		st, ok := ids[id]
		if !ok {
			t.Fatalf("the step %s is missing", id)
		}
		for _, d := range st.DependsOn {
			if _, ok := ids[d]; !ok {
				t.Errorf("%s depends on unknown step %s", id, d)
			}
		}
	}
	// Installations from before Ubuntu have the step done without having read the answer.
	if ids["windeploy"].Revision < 1 {
		t.Error("windeploy is not rerun after an update that adds Ubuntu")
	}
	if !ids["windeploy"].Follows {
		t.Error("Ubuntu cannot be chosen on the Plan page once the plan is done")
	}
	addr, err := conductor.PlanAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[conductor.ServiceName]string{"deploy": "10.20.0.16", "ad": "10.20.0.17", "klient": "10.20.0.18"} {
		if got := addr.Services[n].String(); got != want {
			t.Errorf("%s: %s, vill ha %s", n, got, want)
		}
	}
}

func TestWindeployWorkload(t *testing.T) {
	windows, ubuntu := agentapi.MediaStatus{Dir: "/m/windows"}, agentapi.MediaStatus{Dir: "/m/ubuntu"}
	w := winunattend.Options{AdminPassword: "win-hemlig", JoinPassword: "join-hemlig"}
	u := ubuntuautoinstall.Options{AdminPassword: "ubu-hemlig", ClientsURL: "https://klient.exempel.se"}
	for name, c := range map[string]struct {
		windows, ubuntu agentapi.MediaStatus
		mounts, files   string
	}{
		"both":    {windows, ubuntu, "/ipxe /media /wimboot /ubuntu", "admin-password config.json join-password share-password ubuntu-password"},
		"windows": {windows, agentapi.MediaStatus{}, "/ipxe /media /wimboot", "admin-password config.json join-password share-password"},
		"ubuntu":  {agentapi.MediaStatus{}, ubuntu, "/ipxe /ubuntu", "config.json share-password ubuntu-password"},
	} {
		wl := windeployWorkload("samba", "10.20.0.16", "dela", c.windows, c.ubuntu, w, u)
		var mounts []string
		for _, v := range wl.Volumes {
			if !v.ReadOnly {
				t.Errorf("%s: %s is writable", name, v.Container)
			}
			mounts = append(mounts, v.Container)
		}
		if got := strings.Join(mounts, " "); got != c.mounts {
			t.Errorf("%s: mounts %s", name, got)
		}
		if got := strings.Join(slices.Sorted(maps.Keys(wl.Files)), " "); got != c.files {
			t.Errorf("%s: files %s", name, got)
		}
		if strings.Contains(wl.Files["config.json"], "hemlig") {
			t.Errorf("%s: a password in config.json", name)
		}
	}
}

func TestLDAPWithSambaAD(t *testing.T) {
	sec, err := openSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Secrets: sec}
	s := &conductor.Site{HostIP: "10.20.0.2", Addr: conductor.AddressPlan{Router: netip.MustParseAddr("10.20.0.1")}}
	if p, tl := env.ldapListen(s); p != "" || tl != "" || len(env.ldapSyncClients()) != 1 {
		t.Fatalf("without Samba AD: %q %q %v", p, tl, env.ldapSyncClients())
	}
	if _, err := sec.set(secretSambaActive, "1"); err != nil {
		t.Fatal(err)
	}
	// Samba AD has 389 and 636 on its own address, so the directory must not
	// listen on all addresses.
	p, tl := env.ldapListen(s)
	if p != "127.0.0.1:389,10.20.0.1:389,10.20.0.2:389" || tl != "127.0.0.1:636,10.20.0.1:636,10.20.0.2:636" {
		t.Fatalf("%q %q", p, tl)
	}
	// The sync client is the same name as Samba AD's client certificate.
	if c := env.ldapSyncClients(); len(c) != 2 || c[1] != sambaSyncCert {
		t.Fatalf("%v", c)
	}
}

// Steps that write to the vault must wait for it; otherwise they get there first when
// the plan runs and get "connection refused" (found with image/e2e).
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
			t.Fatalf("the step %s is missing", id)
		}
		if !after(id, map[string]bool{}) {
			t.Errorf("%s writes to the vault but does not wait for the step valv", id)
		}
	}
}
