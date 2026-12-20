package main

import (
	"os"
	"strings"
	"testing"
)

// Samba-avbilden ska följa med på USB-minnet (image/avbilder.txt).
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
	t.Fatalf("%s saknas i image/avbilder.txt", sambaImageDefault)
}
