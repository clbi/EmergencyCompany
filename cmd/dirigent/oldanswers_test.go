package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/plan"
)

// Answers that a conductor with a Swedish GUI saved become today's English choices.
func TestGamlaSvarStore(t *testing.T) {
	fs := plan.FileStore{Path: filepath.Join(t.TempDir(), "plan.json")}
	if err := fs.Save(plan.Saved{
		// The question IDs are the Swedish ones from before they became English.
		Answers: map[string]string{"start.val": "Börja från blankt papper", "m365.val": "Nej", "wifi.ssid": "inget",
			"m365.passkey": "Ja, med passkey via företagets inloggning", "foretag.namn": "Nej"},
		Asked: map[string]plan.Asked{"m365.val": {Step: "m365val", Choices: []string{"Nej", "Ja"}}},
	}); err != nil {
		t.Fatal(err)
	}
	s, err := oldAnswersStore{fs}.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"start.choice": startBlank, "m365.choice": "No", "wifi.ssid": noWifi, "m365.passkey": m365tenant.PasskeyYes, "company.name": "Nej"}
	for k, v := range want {
		if s.Answers[k] != v {
			t.Errorf("%s = %q, vill ha %q", k, s.Answers[k], v)
		}
	}
	if c := s.Asked["m365.choice"].Choices; c[0] != "No" || c[1] != m365tenant.Yes {
		t.Errorf("val = %v", c)
	}
}

func TestGamlaM365Atgarder(t *testing.T) {
	dir := t.TempDir()
	b, _ := json.Marshal(m365tenant.State{Users: []m365.UserResult{{UID: "a", Action: "spärrad, borttagen ur katalogen"}, {UID: "b", Action: "finns inte i katalogen"}}})
	if err := os.WriteFile(filepath.Join(dir, "m365.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := m365tenant.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if u := st.Get().Users; u[0].Action != m365.Blocked || u[1].Action != m365tenant.NotInDirectory {
		t.Errorf("actions = %+v", u)
	}
}

// A plan saved with the services' Swedish names goes on with the new ones, and
// only the steps that have the names in them run again (ADR 0053).
func TestOldServiceNamesInPlan(t *testing.T) {
	env := &Env{StateDir: t.TempDir(), M365: &m365tenant.Capability{}}
	known := map[string]bool{}
	for _, s := range Steps(env) {
		known[s.ID] = true
	}
	for _, id := range renamedSteps {
		if !known[id] {
			t.Errorf("there is no step %q", id)
		}
	}
	fs := plan.FileStore{Path: filepath.Join(t.TempDir(), "plan.json")}
	saved := plan.Saved{Steps: map[string]plan.Status{}, Asked: map[string]plan.Asked{"q": {Step: "backuplager", Readers: []string{"klienthantering"}}},
		Answers: map[string]string{"q": "a"}}
	for _, id := range []string{"router", "ntp", "pki", "chatt", "valv", "filserver", "klienthantering", "backuplager"} {
		saved.Steps[id] = plan.Status{ID: id, State: plan.Done}
	}
	if err := fs.Save(saved); err != nil {
		t.Fatal(err)
	}
	s, err := oldAnswersStore{fs}.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Steps) != len(saved.Steps) {
		t.Fatalf("steps: %v", s.Steps)
	}
	for id, want := range map[string]plan.State{"router": plan.Pending, "ntp": plan.Done, "pki": plan.Done, "chat": plan.Pending,
		"vault": plan.Pending, "fileserver": plan.Pending, "clientmgmt": plan.Pending, "backupstore": plan.Pending} {
		if st := s.Steps[id]; st.State != want || st.ID != id {
			t.Errorf("%s = %+v, want %s", id, st, want)
		}
		if !known[id] {
			t.Errorf("there is no step %q", id)
		}
	}
	if a := s.Asked["q"]; a.Step != "backupstore" || a.Readers[0] != "clientmgmt" {
		t.Errorf("asked = %+v", a)
	}

	// With the new names nothing runs again.
	s.Steps["router"] = plan.Status{ID: "router", State: plan.Done}
	if err := fs.Save(s); err != nil {
		t.Fatal(err)
	}
	if s, err = (oldAnswersStore{fs}).Load(); err != nil || s.Steps["router"].State != plan.Done {
		t.Fatalf("the router runs again: %+v, %v", s.Steps["router"], err)
	}
}
