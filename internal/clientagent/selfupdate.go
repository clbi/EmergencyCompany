package clientagent

// Updates of what client management hands out (ADR 0021): the agent
// itself and socd-agent. Handed-out programs are reinstalled when the file is replaced
// (Package.Upgrade).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// ErrUpdated means that the agent has replaced itself and should be restarted.
// The service manager (the Windows service, launchd or systemd) starts the
// new one.
var ErrUpdated = errors.New("the client agent is updated and restarts")

// installedFile is what the agent has installed: the SHA-256 of socd-agent, so
// that it is reinstalled when client management gets a new version.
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
		a.log().Warn("cannot save what is installed", "error", err)
	}
}

// needsInstall says whether socd-agent should be installed: if it is
// missing, or if it was installed from another file than the one
// client management hands out now. If it is installed but it is unknown which file
// it came from (installed before the agent started remembering, or by someone
// else) it counts as current, so that not all computers reinstall
// everything at once.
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

// selfUpdate replaces the agent with u if it has another version. The previous one is
// saved as .forra next to it. True means that the agent should be restarted.
func (a *Agent) selfUpdate(ctx context.Context, u *clientapi.AgentUpdate) bool {
	if u == nil || u.Version == "" || u.URL == "" || u.Version == a.Version || a.Exe == "" {
		return false
	}
	tmp := a.Exe + ".ny"
	if err := a.download(ctx, u.URL, u.SHA256, tmp); err != nil {
		_ = os.Remove(tmp)
		a.fail("new client agent %s: %v", u.Version, err)
		return false
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		a.fail("new client agent %s: %v", u.Version, err)
		return false
	}
	old := a.Exe + ".forra"
	_ = os.Remove(old)
	// Windows allows the running file to be renamed but not to be
	// overwritten.
	if err := os.Rename(a.Exe, old); err != nil {
		_ = os.Remove(tmp)
		a.fail("new client agent %s: %v", u.Version, err)
		return false
	}
	if err := os.Rename(tmp, a.Exe); err != nil {
		_ = os.Rename(old, a.Exe)
		a.fail("new client agent %s: %v", u.Version, err)
		return false
	}
	a.log().Info("the client agent is updated, restarting", "version", a.Version, "new_version", u.Version)
	return true
}
