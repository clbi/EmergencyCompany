package kiosk

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstall(t *testing.T) {
	root := t.TempDir()
	script := filepath.Join(root, Script)
	// An older version from the image, as on a machine that was installed before.
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if changed, err := install(root); err != nil || !changed {
		t.Fatalf("first time: changed %v, %v", changed, err)
	}
	if changed, err := install(root); err != nil || changed {
		t.Fatalf("second time: changed %v, %v", changed, err)
	}
	st, err := os.Stat(script)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("the script: %v, %v", st, err)
	}
	b, _ := os.ReadFile(script)
	if !strings.Contains(string(b), "--load-extension="+ExtensionDir+" ") {
		t.Fatal("the script does not load the extension")
	}
	unit, err := os.ReadFile("../../image/mkosi.extra/usr/lib/systemd/system/ec-kiosk.service")
	if err != nil || !strings.Contains(string(unit), "-- "+Script+"\n") {
		t.Fatalf("ec-kiosk.service does not start %s: %v", Script, err)
	}

	// Chromium refuses the whole extension if a file in the manifest is missing.
	dir := filepath.Join(root, ExtensionDir)
	b, err = os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Background struct {
			ServiceWorker string `json:"service_worker"`
		}
		ContentScripts []struct{ JS []string } `json:"content_scripts"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Background.ServiceWorker == "" || len(m.ContentScripts) == 0 {
		t.Fatalf("the manifest: %+v", m)
	}
	for _, f := range append([]string{m.Background.ServiceWorker, "failed.html", "failed.js"}, m.ContentScripts[0].JS...) {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v, %v", f, st, err)
		}
	}
}
