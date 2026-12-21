package klientagent

// Uppdateringar av det klienthanteringen delar ut (ADR 0021): agenten
// själv och socd-agent. Utdelade program installeras om när filen byts ut
// (Package.Upgrade).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// ErrUpdated betyder att agenten har bytt ut sig själv och ska startas om.
// Tjänstehanteraren (Windows-tjänsten, launchd eller systemd) startar den
// nya.
var ErrUpdated = errors.New("klientagenten är uppdaterad och startar om")

// installedFile är vad agenten har installerat: SHA-256 för socd-agent, så
// att den installeras om när klienthanteringen får en ny version.
const installedFile = "installerat.json"

type installed struct {
	Socd string `json:"socd,omitempty"`
}

func (a *Agent) loadInstalled() installed {
	var in installed
	if b, err := os.ReadFile(filepath.Join(a.Dir, installedFile)); err == nil {
		_ = json.Unmarshal(b, &in)
	}
	return in
}

func (a *Agent) saveInstalled(in installed) {
	b, _ := json.MarshalIndent(in, "", "  ")
	if err := os.WriteFile(filepath.Join(a.Dir, installedFile), b, 0o600); err != nil {
		a.log().Warn("kan inte spara vad som är installerat", "fel", err)
	}
}

// needsInstall säger om socd-agent ska installeras: om det
// saknas, eller om det installerades från en annan fil än den
// klienthanteringen delar ut nu. Är det installerat men okänt vilken fil
// det kom från (installerat innan agenten började minnas, eller av någon
// annan) räknas det som aktuellt, så att inte alla datorer installerar om
// allt på en gång.
func needsInstall(present bool, remembered *string, sum string) bool {
	if !present {
		return true
	}
	if *remembered == "" {
		*remembered = strings.ToLower(sum)
		return false
	}
	return !strings.EqualFold(*remembered, sum)
}

// selfUpdate byter agenten mot u om den har en annan version. Den förra
// sparas som .forra bredvid. Sant betyder att agenten ska startas om.
func (a *Agent) selfUpdate(ctx context.Context, u *klientapi.AgentUpdate) bool {
	if u == nil || u.Version == "" || u.URL == "" || u.Version == a.Version || a.Exe == "" {
		return false
	}
	tmp := a.Exe + ".ny"
	if err := a.download(ctx, u.URL, u.SHA256, tmp); err != nil {
		_ = os.Remove(tmp)
		a.fail("ny klientagent %s: %v", u.Version, err)
		return false
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		a.fail("ny klientagent %s: %v", u.Version, err)
		return false
	}
	old := a.Exe + ".forra"
	_ = os.Remove(old)
	// Windows tillåter att den körande filen byter namn men inte att den
	// skrivs över.
	if err := os.Rename(a.Exe, old); err != nil {
		_ = os.Remove(tmp)
		a.fail("ny klientagent %s: %v", u.Version, err)
		return false
	}
	if err := os.Rename(tmp, a.Exe); err != nil {
		_ = os.Rename(old, a.Exe)
		a.fail("ny klientagent %s: %v", u.Version, err)
		return false
	}
	a.log().Info("klientagenten uppdaterad, startar om", "version", a.Version, "ny_version", u.Version)
	return true
}
