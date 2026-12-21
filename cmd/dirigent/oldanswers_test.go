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
