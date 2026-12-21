package main

import (
	"os"
	"strings"
	"testing"
)

// The Samba image must come along on the USB stick (image/avbilder.txt).
func TestSambaImageOnUSB(t *testing.T) {
	b, err := os.ReadFile("../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == sambaImageDefault {
			return
		}
	}
	t.Fatalf("%s is missing in image/avbilder.txt", sambaImageDefault)
}
