package export

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealed(t *testing.T) {
	k, err := NewSealKey("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	data, err := WriteSealed(sample(), k)
	if err != nil {
		t.Fatal(err)
	}
	again, err := WriteSealed(sample(), k)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(data) || bytes.Contains(data, []byte("manifest")) || bytes.Equal(data[:80], again[:80]) {
		t.Fatal("the package is not sealed with a key of its own")
	}
	b, err := Read(data, "correct horse battery")
	if err != nil || b.Manifest.Suggestions.Company != "Exempel AB" {
		t.Fatalf("%v %+v", err, b)
	}
	for _, pass := range []string{"", "wrong"} {
		if _, err := Read(data, pass); !errors.Is(err, ErrPassphrase) {
			t.Errorf("passphrase %q: %v", pass, err)
		}
	}
	for _, i := range []int{12, 30, 70, len(data) - 1} {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		if _, err := Read(bad, "correct horse battery"); err == nil {
			t.Errorf("changed byte %d was accepted", i)
		}
	}
	if _, err := Read(data[:40], "x"); err == nil {
		t.Error("a cut-off package was accepted")
	}
}
