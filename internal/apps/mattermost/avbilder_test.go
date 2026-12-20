package mattermost

import (
	"os"
	"strings"
	"testing"
)

// Standardavbilderna ska följa med på USB-minnet (image/avbilder.txt).
func TestDefaultImagesOnUSB(t *testing.T) {
	b, err := os.ReadFile("../../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			refs[l] = true
		}
	}
	for _, img := range []string{DefaultImage, DefaultDBImage} {
		if !refs[img] {
			t.Errorf("%s saknas i image/avbilder.txt", img)
		}
	}
}
