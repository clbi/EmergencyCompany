package clientagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Programs from the Computers page: winget installs them on Windows (ADR 0030)
// with the script from unattended-installer, apt and snap on Ubuntu (ADR 0050).
// It can take long, so it runs beside the check-ins.
const (
	appsStateFile  = "apps.json"
	appsTimeout    = 2 * time.Hour
	appsRetryAfter = time.Hour
	// After appsQuickTries failures in a row it is probably not the network,
	// and then a try a day is enough.
	appsQuickTries = 5
	appsEvery      = 24 * time.Hour
	// A computer that is off at the hour for updates upgrades its programs at
	// another time when this long has passed.
	appsOverdue = 7 * 24 * time.Hour
)

// AppInstaller runs Install-Apps.ps1 as SYSTEM. Systems that have neither it nor
// PackageInstaller get no programs.
type AppInstaller interface {
	// InstallApps installs the programs in the file apps for all users and
	// writes the outcome to the file result. noUpgrade leaves those that are
	// already installed alone.
	InstallApps(ctx context.Context, script, apps, result string, noUpgrade bool) error
}

// appsState is what the agent remembers about the programs.
type appsState struct {
	// Results are by the program's id.
	Results map[string]clientapi.AppResult `json:"results"`
	Tried   time.Time                      `json:"tried,omitzero"`
	// Failures is how many times in a row something has failed.
	Failures int       `json:"failures,omitempty"`
	Upgraded time.Time `json:"upgraded,omitzero"`
}

func (a *Agent) loadApps() appsState {
	a.appsMu.Lock()
	defer a.appsMu.Unlock()
	st := appsState{}
	if b, err := os.ReadFile(filepath.Join(a.Dir, appsStateFile)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if st.Results == nil {
		st.Results = map[string]clientapi.AppResult{}
	}
	return st
}

func (a *Agent) saveApps(st appsState) error {
	a.appsMu.Lock()
	defer a.appsMu.Unlock()
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(a.Dir, appsStateFile), b, 0o600)
}

// appResults gives the latest results to the report.
func (a *Agent) appResults() []clientapi.AppResult {
	var out []clientapi.AppResult
	for _, r := range a.loadApps().Results {
		out = append(out, r)
	}
	slices.SortFunc(out, func(x, y clientapi.AppResult) int { return strings.Compare(x.ID, y.ID) })
	return out
}

// appsDue gives the programs to install now, and whether those that are
// installed should be upgraded.
func appsDue(st appsState, in *clientapi.Apps, now time.Time) (ids []string, upgrade bool) {
	var failed []string
	for _, id := range in.IDs {
		switch r, known := st.Results[id]; {
		case !known:
			ids = append(ids, id)
		case !r.Installed:
			failed = append(failed, id)
		}
	}
	wait := appsRetryAfter
	if st.Failures >= appsQuickTries {
		wait = appsEvery
	}
	if now.Sub(st.Tried) >= wait {
		ids = append(ids, failed...)
	}
	if len(ids) > 0 || !in.Upgrade || len(in.IDs) == 0 {
		return ids, false
	}
	since := now.Sub(st.Upgraded)
	if since >= appsOverdue || (now.Hour() == in.UpgradeHour && since >= appsEvery/2) {
		return in.IDs, true
	}
	return nil, false
}

// applyApps starts the installation of the programs that are missing, or the
// daily upgrade, unless one is already running.
func (a *Agent) applyApps(ctx context.Context, in *clientapi.Apps) {
	var install func(ctx context.Context, in *clientapi.Apps, ids []string, noUpgrade bool) (map[string]clientapi.AppResult, error)
	switch inst := a.Sys.(type) {
	case PackageInstaller:
		install = func(ctx context.Context, _ *clientapi.Apps, ids []string, _ bool) (map[string]clientapi.AppResult, error) {
			ctx, cancel := context.WithTimeout(ctx, appsTimeout)
			defer cancel()
			return inst.InstallPackages(ctx, ids), nil
		}
	case AppInstaller:
		install = func(ctx context.Context, in *clientapi.Apps, ids []string, noUpgrade bool) (map[string]clientapi.AppResult, error) {
			return a.runInstallApps(ctx, inst, in, ids, noUpgrade)
		}
	default:
		return
	}
	if a.appsBusy.Load() {
		return
	}
	if in == nil {
		in = &clientapi.Apps{}
	}
	st := a.loadApps()
	// Programs taken off the list stay on the computer but are no longer reported.
	n := len(st.Results)
	for id := range st.Results {
		if !slices.Contains(in.IDs, id) {
			delete(st.Results, id)
		}
	}
	if len(st.Results) != n {
		if err := a.saveApps(st); err != nil {
			a.fail("programs: %v", err)
			return
		}
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	ids, upgrade := appsDue(st, in, now)
	if len(ids) == 0 {
		return
	}
	a.log().Info("installing programs", "programs", strings.Join(ids, " "), "upgrade", upgrade)
	a.appsBusy.Store(true)
	a.appsWG.Add(1)
	go func() {
		defer a.appsWG.Done()
		defer a.appsBusy.Store(false)
		res, err := install(ctx, in, ids, !upgrade)
		a.saveAppResults(ctx, res, err, st, ids, upgrade, now)
	}()
}

func (a *Agent) saveAppResults(ctx context.Context, res map[string]clientapi.AppResult, err error, st appsState, ids []string, upgrade bool, now time.Time) {
	if ctx.Err() != nil {
		return // the service is stopping; it starts over next time
	}
	st.Tried = now
	failed := false
	for _, id := range ids {
		r, ok := res[id]
		if !ok {
			r = clientapi.AppResult{ID: id, Error: "no result from the installation"}
			if err != nil {
				r.Error = err.Error()
			}
		}
		if !r.Installed {
			failed = true
			a.log().Warn("the program could not be installed", "program", id, "error", r.Error)
			// It is still there if only the upgrade failed.
			r.Installed = upgrade && st.Results[id].Installed
		}
		st.Results[id] = r
	}
	if failed {
		st.Failures++
	} else {
		st.Failures = 0
		a.log().Info("the programs are installed", "programs", strings.Join(ids, " "))
	}
	// Newly installed programs are the latest version.
	if upgrade || st.Upgraded.IsZero() {
		st.Upgraded = now
	}
	if err := a.saveApps(st); err != nil {
		a.log().Error("the state of the programs could not be saved", "error", err)
	}
}

func (a *Agent) runInstallApps(ctx context.Context, inst AppInstaller, in *clientapi.Apps, ids []string, noUpgrade bool) (map[string]clientapi.AppResult, error) {
	sum := sha256.Sum256([]byte(in.Script))
	if !strings.EqualFold(hex.EncodeToString(sum[:]), in.SHA256) {
		return nil, errors.New("the install script's SHA-256 does not match")
	}
	dir := filepath.Join(a.Dir, "apps")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	script, list, result := filepath.Join(dir, "Install-Apps.ps1"), filepath.Join(dir, "apps.json"), filepath.Join(dir, "apps-result.json")
	b, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	for name, data := range map[string][]byte{script: []byte(in.Script), list: b} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(result); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, appsTimeout)
	defer cancel()
	// The script exits with an error when any program failed, and says which in
	// the result. Its error only matters when there is no result.
	runErr := inst.InstallApps(ctx, script, list, result, noUpgrade)
	b, err = os.ReadFile(result)
	if err != nil {
		if runErr != nil {
			return nil, runErr
		}
		return nil, fmt.Errorf("the install script gave no result: %w", err)
	}
	var rows []struct {
		ID, Message string
		Ok          bool
	}
	// Windows PowerShell starts UTF-8 files with a byte order mark.
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &rows); err != nil {
		return nil, fmt.Errorf("the install script's result: %w", err)
	}
	out := map[string]clientapi.AppResult{}
	for _, r := range rows {
		out[r.ID] = clientapi.AppResult{ID: r.ID, Installed: r.Ok, Error: r.Message}
	}
	return out, nil
}

// InstallApps implements AppInstaller on a simulated Windows. Programs whose
// id starts with "Missing." fail.
func (s *Simulated) InstallApps(_ context.Context, _, apps, result string, _ bool) error {
	if s.Platform != "" && s.Platform != clientapi.Windows {
		return errors.New("winget is only on Windows")
	}
	b, err := os.ReadFile(apps)
	if err != nil {
		return err
	}
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	rows := []map[string]any{}
	for _, id := range ids {
		row := map[string]any{"Id": id, "ExitCode": 0, "Ok": true, "Message": ""}
		if strings.HasPrefix(id, "Missing.") {
			row["ExitCode"], row["Ok"], row["Message"] = -1978335212, false, "winget has no app with this id"
		} else if !slices.Contains(st.Apps, id) {
			st.Apps = append(st.Apps, id)
		}
		rows = append(rows, row)
	}
	if err := s.save(st); err != nil {
		return err
	}
	b, _ = json.Marshal(rows)
	return os.WriteFile(result, append([]byte("\xef\xbb\xbf"), b...), 0o600)
}
