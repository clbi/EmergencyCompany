package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func remainingEnv(t *testing.T) (*Env, *fakeDirectory, map[string]string, map[string]bool) {
	t.Helper()
	dir := newFakeDirectory()
	stateDir := t.TempDir()
	reg, err := hosts.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := m365tenant.OpenStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{"company.name": "Contoso AB", "company.domain": "contoso.se", "network.subnet": "10.20.0.0/24"}
	done := map[string]bool{}
	env := &Env{StateDir: stateDir, Hosts: reg, Directory: &directory{fake: dir}, M365: &m365tenant.Capability{Store: ms},
		Plan: &fakePlan{answers: answers, done: done}}
	return env, dir, answers, done
}

func getRemaining(t *testing.T, h http.Handler) map[string]remainingItem {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/remaining", nil))
	var items []remainingItem
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	out := map[string]remainingItem{}
	for _, i := range items {
		out[i.ID] = i
	}
	return out
}

func putRemaining(h http.Handler, id, body string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/remaining/"+id, strings.NewReader(body)))
	return w.Code
}

func TestRemainingFollowsThePlan(t *testing.T) {
	ctx := context.Background()
	env, dir, answers, done := remainingEnv(t)
	h := env.remainingAPI()
	if got := getRemaining(t, h); len(got) != 0 {
		t.Fatalf("items before any step is done: %v", got)
	}

	done["ldap"], done["idp"], done["backuplager"] = true, true, true
	got := getRemaining(t, h)
	if got["admins"].Done || got["users"].Done || got["backup-disks"].Done || len(got) != 3 {
		t.Fatalf("items = %+v", got)
	}

	// The conductor sees by itself when they are done.
	_, _ = dir.PutUser(ctx, ldap.User{UID: "anna"})
	_, _ = dir.PutGroup(ctx, ldap.Group{CN: conductor.AdminGroup, Members: []string{"anna"}})
	if got = getRemaining(t, h); !got["admins"].Done || got["users"].Done {
		t.Fatalf("one administrator: %+v", got)
	}
	_, _ = dir.PutUser(ctx, ldap.User{UID: "bo"})
	if err := writeJSONFile(filepath.Join(env.StateDir, backupDisksFile), backupDisksState{Last: 1}); err != nil {
		t.Fatal(err)
	}
	if got = getRemaining(t, h); !got["users"].Done || got["backup-disks"].Done || !strings.HasPrefix(got["backup-disks"].Status, "1 of 2") {
		t.Fatalf("one disk: %+v", got)
	}
	if err := writeJSONFile(filepath.Join(env.StateDir, backupDisksFile), backupDisksState{Last: 2}); err != nil {
		t.Fatal(err)
	}
	if got = getRemaining(t, h); !got["backup-disks"].Done || got["backup-disks"].Marked {
		t.Fatalf("two disks: %+v", got)
	}

	// Only what the company chose is listed.
	done["macochlinux"], done["windowsmedia"] = true, true
	answers["wifi.ssid"], answers["windows.download"], answers["windows.media"] = noWifi, dlOwn, skipMedia
	got = getRemaining(t, h)
	if _, ok := got["wifi"]; ok {
		t.Error("Wi-Fi is listed although the company has none")
	}
	if _, ok := got["windows-media"]; !ok {
		t.Error("the skipped Windows media is not listed")
	}
	answers["windows.download"] = dlSkip
	delete(answers, "windows.media")
	got = getRemaining(t, h)
	if _, ok := got["windows-media"]; !ok {
		t.Error("the Windows media skipped in the list is not listed")
	}
	answers["wifi.ssid"] = "Contoso"
	if got = getRemaining(t, h); !strings.Contains(got["wifi"].Help, "10.20.0.1,") || !strings.Contains(got["wifi"].Help, `"Contoso"`) {
		t.Errorf("wifi = %+v", got["wifi"])
	}
}

func TestRemainingMarks(t *testing.T) {
	env, _, _, done := remainingEnv(t)
	done["intranet"] = true
	h := env.remainingAPI()
	if c := putRemaining(h, "contact-list", `{"done":true}`); c != http.StatusNoContent {
		t.Fatalf("mark: %d", c)
	}
	// The mark survives a restart of the conductor.
	h = env.remainingAPI()
	if it := getRemaining(t, h)["contact-list"]; !it.Done || !it.Marked {
		t.Fatalf("marked: %+v", it)
	}
	if c := putRemaining(h, "contact-list", `{"done":false}`); c != http.StatusNoContent {
		t.Fatalf("undo: %d", c)
	}
	if it := getRemaining(t, h)["contact-list"]; it.Done || it.Marked {
		t.Fatalf("undone: %+v", it)
	}
	if c := putRemaining(h, "nothing", `{"done":true}`); c != http.StatusNotFound {
		t.Fatalf("unknown item: %d", c)
	}
	if err := os.WriteFile(filepath.Join(env.StateDir, remainingFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := putRemaining(h, "contact-list", `{"done":true}`); c != http.StatusInternalServerError {
		t.Fatalf("damaged file: %d", c)
	}
}

func TestRemainingM365(t *testing.T) {
	env, _, answers, done := remainingEnv(t)
	done["m365doman"], done["m365anvandare"] = true, true
	answers["m365.dnsrecords"] = m365tenant.DNSLater
	h := env.remainingAPI()
	if got := getRemaining(t, h); len(got) != 0 {
		t.Fatalf("M365 is not used: %+v", got)
	}
	_ = env.M365.Store.Update(func(s *m365tenant.State) { s.Enabled = true })
	got := getRemaining(t, h)
	for _, id := range []string{"m365-dns", "m365-licence", "m365-passwords"} {
		if _, ok := got[id]; !ok {
			t.Errorf("%s is missing: %+v", id, got)
		}
	}
	answers["m365.dnsrecords"] = "The records are added"
	_ = env.M365.Store.Update(func(s *m365tenant.State) { s.SKU, s.Passkey = "sku", true })
	if got := getRemaining(t, h); len(got) != 0 {
		t.Fatalf("everything is done: %+v", got)
	}
}

func TestRemainingVPN(t *testing.T) {
	for _, c := range []struct {
		name, endpoint, wan, id, want string
	}{
		{"public address on the router", "203.0.113.7", "203.0.113.7", "", ""},
		{"private answer", "192.168.1.20", "192.168.1.20", "vpn-address", "is private"},
		{"behind the provider's router", "203.0.113.7", "192.168.1.20", "vpn-reachable", "to 192.168.1.20, UDP 51820"},
		{"carrier NAT", "203.0.113.7", "100.70.0.3", "vpn-reachable", "private address 100.70.0.3"},
		{"name", "vpn.contoso.se", "203.0.113.7", "vpn-reachable", "vpn.contoso.se points to"},
		{"own port", "203.0.113.7:4500", "192.168.1.20", "vpn-reachable", "Forward UDP 4500"},
		{"another address", "203.0.113.7", "203.0.113.9", "vpn-reachable", "but the router has"},
		{"the host does not respond", "203.0.113.7", "", "vpn-reachable", "If the router sits behind"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := vpnItems(c.endpoint, c.wan, remainingLink{})
			if c.id == "" {
				if len(got) != 0 {
					t.Fatalf("got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].ID != c.id || !strings.Contains(got[0].Help, c.want) {
				t.Fatalf("got %+v", got)
			}
		})
	}
}
