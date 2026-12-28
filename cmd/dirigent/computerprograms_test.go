package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
)

func TestComputerPrograms(t *testing.T) {
	ctx := context.Background()
	env, ms, _, _ := miljoEnv(t)
	h := env.computersAPI(ctx, func(*http.Request) string { return "anna" })
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	view := func() programsView {
		t.Helper()
		rec := do("GET", "/api/datorer/program", "")
		var v programsView
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return v
	}
	if v := view(); v.Note == "" || v.USB || len(v.Catalog) == 0 {
		t.Fatalf("before the file exists: %+v", v)
	}

	commitFile(t, ms, appsFile)
	if rec := do("PUT", "/api/datorer/program", `{"apps":["Mozilla.Firefox","7zip.7zip","Mozilla.Firefox"]}`); rec.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	want := []string{"7zip.7zip", "Mozilla.Firefox"}
	if v := view(); v.Note != "" || !slices.Equal(v.Apps, want) {
		t.Fatalf("after saving: %+v", v)
	}
	// The default for the updates must not disappear when the policy moves
	// into the file.
	p, err := env.clientPolicy(ctx)
	if err != nil || !slices.Equal(p.Apps, want) || p.Updates != defaultClientPolicy.Updates {
		t.Fatalf("policy: %+v %v", p, err)
	}

	// Each system's programs are saved without touching the other's.
	if rec := do("PUT", "/api/datorer/program", `{"ubuntuApps":["snap:spotify","apt:vlc"]}`); rec.Code != http.StatusNoContent {
		t.Fatalf("save for Ubuntu: %d %s", rec.Code, rec.Body)
	}
	if p, err := env.clientPolicy(ctx); err != nil || !slices.Equal(p.Apps, want) || !slices.Equal(p.UbuntuApps, []string{"apt:vlc", "snap:spotify"}) {
		t.Fatalf("policy: %+v %v", p, err)
	}
	if v := view(); len(v.UbuntuApps) != 2 || len(v.UbuntuCatalog) == 0 {
		t.Fatalf("after saving for Ubuntu: %+v", v)
	}
	if rec := do("PUT", "/api/datorer/program", `{"ubuntuApps":["vlc"]}`); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "not a program for Ubuntu") {
		t.Fatalf("invalid id for Ubuntu: %d %s", rec.Code, rec.Body)
	}

	if rec := do("PUT", "/api/datorer/program", `{"apps":["a & del"]}`); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "winget id") {
		t.Fatalf("invalid id: %d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/api/datorer/program", `{"apps":[]}`); rec.Code != http.StatusNoContent || len(view().Apps) != 0 || len(view().UbuntuApps) != 2 {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/api/datorer/usb", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "client management") {
		t.Fatalf("USB before the steps: %d %s", rec.Code, rec.Body)
	}
}

// The network installation, the VMs and the USB stick share these settings.
func TestUnattendOptions(t *testing.T) {
	env, _, _, _ := miljoEnv(t)
	env.Secrets, _ = openSecrets(env.StateDir)
	if _, err := env.Secrets.set("sambaad.ec-join", "joinpw"); err != nil {
		t.Fatal(err)
	}
	addr, err := conductor.PlanAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	s := &conductor.Site{Company: "Contoso AB", Domain: "contoso.se", Addr: addr}
	o, err := env.unattendOptions(s, joinSamba, agentapi.MediaStatus{Language: usbDefaultLanguage}, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if o.JoinPassword != "joinpw" || o.Domain != "ad.contoso.se" || o.UILanguage != "en-GB" || o.AdminPassword == "" || o.SetupSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("%+v", o)
	}
}
