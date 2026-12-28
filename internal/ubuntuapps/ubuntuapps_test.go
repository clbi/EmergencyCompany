package ubuntuapps

import (
	"os"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range Catalog() {
		if !ValidID(a.ID) || a.Name == "" || a.Category == "" || seen[a.ID] {
			t.Errorf("%+v", a)
		}
		seen[a.ID] = true
	}
	if len(seen) < 20 {
		t.Errorf("%d programs", len(seen))
	}
}

func TestValidID(t *testing.T) {
	for _, s := range []string{"apt:g++", "apt:docker.io", "snap:x", "snap:teams-for-linux"} {
		if !ValidID(s) {
			t.Errorf("%q is refused", s)
		}
	}
	// apt removes a package whose name is followed by a minus sign.
	for _, s := range []string{"vlc", "apt:vlc-", "apt:-y", "apt:", "snap:--classic", "snap:a b", "deb:vlc", "apt:vlc\nx", "apt:VLC", "apt:/tmp/x.deb"} {
		if ValidID(s) {
			t.Errorf("%q is accepted", s)
		}
	}
	b, err := os.ReadFile("../../docs/company.schema.json")
	if err != nil || !strings.Contains(string(b), `"`+id.String()+`"`) {
		t.Errorf("company.schema.json has another pattern: %v", err)
	}
}
