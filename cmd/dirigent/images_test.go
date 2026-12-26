package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// These images must come along on the USB stick (image/avbilder.txt).
func TestImagesOnUSB(t *testing.T) {
	b, err := os.ReadFile("../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for _, ref := range []string{sambaImageDefault, templateDB} {
		if !slices.Contains(lines, ref) {
			t.Errorf("%s is missing in image/avbilder.txt", ref)
		}
	}
}
