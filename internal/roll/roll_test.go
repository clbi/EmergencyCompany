package roll

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoll(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "roll")
	if Read(p) != "" || IsSammaMaskin(p) {
		t.Fatal("a machine without a role file is not installed")
	}
	_ = os.WriteFile(p, []byte("dirigent-och-vard\n"), 0o644)
	if !IsSammaMaskin(p) {
		t.Fatal("the role was not read")
	}
	code := filepath.Join(dir, "run", "parningskod")
	if err := WriteCode(code, "123456"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(code); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the code is readable by others: %v", fi.Mode())
	}
	if c, err := ReadCode(code); err != nil || c != "123456" {
		t.Fatalf("%q %v", c, err)
	}
}
