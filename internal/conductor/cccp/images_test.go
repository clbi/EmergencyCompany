package cccp

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The database's image must be on the USB stick (image/avbilder.txt).
func TestDefaultImageOnUSB(t *testing.T) {
	b, err := os.ReadFile("../../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(strings.Fields(string(b)), DefaultDBImage) {
		t.Fatalf("%s is missing in image/avbilder.txt", DefaultDBImage)
	}
}
