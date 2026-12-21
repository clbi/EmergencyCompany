package mattermost

import (
	"os"
	"strings"
	"testing"
)

// The default images must be on the USB stick (image/avbilder.txt).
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
			t.Errorf("%s missing in image/avbilder.txt", img)
		}
	}
}
