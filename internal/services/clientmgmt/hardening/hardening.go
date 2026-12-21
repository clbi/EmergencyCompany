// Package harda contains the hardening scripts that client management gives
// the computers (ADR 0016). The scripts follow CCCP's profile baseline and are run by
// the client agent as SYSTEM or root when they change and once a day.
package hardening

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

//go:embed windows.ps1 linux.sh macos.sh
var scripts embed.FS

var names = map[string]string{
	clientapi.Windows: "windows.ps1",
	clientapi.Linux:   "linux.sh",
	clientapi.Darwin:  "macos.sh",
}

// For gives the hardening script for a platform, or nil for an unknown one.
func For(platform string) *clientapi.Hardening {
	name, ok := names[platform]
	if !ok {
		return nil
	}
	b, err := scripts.ReadFile(name)
	if err != nil {
		panic(err) // embedded file
	}
	sum := sha256.Sum256(b)
	return &clientapi.Hardening{Name: name, Script: string(b), SHA256: hex.EncodeToString(sum[:])}
}
