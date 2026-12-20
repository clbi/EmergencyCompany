package banner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	tty := filepath.Join(t.TempDir(), "tty")
	if err := os.WriteFile(tty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	Write(&w, []string{tty, "/finns/inte"}, Box("rad 1", "rad 2"))
	got, _ := os.ReadFile(tty)
	if !strings.Contains(w.String(), "rad 2") || !strings.Contains(string(got), "rad 1\r\n") {
		t.Fatalf("%q %q", w.String(), got)
	}
}
