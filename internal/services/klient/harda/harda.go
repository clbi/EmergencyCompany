// Package harda innehåller härdningsskripten som klienthanteringen ger
// datorerna (ADR 0016). Skripten följer CCCP:s profil baseline och körs av
// klientagenten som SYSTEM eller root när de ändras och en gång per dygn.
package harda

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

//go:embed windows.ps1 linux.sh macos.sh
var scripts embed.FS

var names = map[string]string{
	klientapi.Windows: "windows.ps1",
	klientapi.Linux:   "linux.sh",
	klientapi.Darwin:  "macos.sh",
}

// For ger härdningsskriptet för en plattform, eller nil för en okänd.
func For(platform string) *klientapi.Hardening {
	name, ok := names[platform]
	if !ok {
		return nil
	}
	b, err := scripts.ReadFile(name)
	if err != nil {
		panic(err) // inbäddad fil
	}
	sum := sha256.Sum256(b)
	return &klientapi.Hardening{Name: name, Script: string(b), SHA256: hex.EncodeToString(sum[:])}
}
