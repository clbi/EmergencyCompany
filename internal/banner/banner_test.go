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
	Write(&w, []string{tty, "/does/not-exist"}, Box("line 1", "line 2"))
	got, _ := os.ReadFile(tty)
	if !strings.Contains(w.String(), "line 2") || !strings.Contains(string(got), "line 1\r\n") {
		t.Fatalf("%q %q", w.String(), got)
	}
}
