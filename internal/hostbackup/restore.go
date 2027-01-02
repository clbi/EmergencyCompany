package hostbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/oldnames"
	"github.com/clbi/emergencycompany/internal/runtime"
)

// sambaRestoreDir is sambaad.RestoreDir: where the service looks for a backup
// to read back.
const sambaRestoreDir = "aterstall"

var snapshotRE = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// cleanSubPath checks a folder under /data.
func cleanSubPath(p string) (string, error) {
	p = strings.Trim(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	if p == "" || p == "." {
		return "", errors.New("give a folder")
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", errors.New("invalid folder")
		}
	}
	return p, nil
}

// snapshotPath is the path the snapshot backed up, and
// checks that it belongs to the workload.
func (b *Backup) snapshotPath(ctx context.Context, env []string, id, workload string) (string, error) {
	cmd := exec.CommandContext(ctx, b.restic(), "snapshots", "--json", id)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("restic snapshots: %w", err)
	}
	var snaps []struct {
		Paths []string `json:"paths"`
		Tags  []string `json:"tags"`
	}
	if err := json.Unmarshal(out, &snaps); err != nil || len(snaps) != 1 || len(snaps[0].Paths) != 1 {
		return "", fmt.Errorf("the snapshot %s does not exist", id)
	}
	ok := false
	for _, t := range snaps[0].Tags {
		// A backup from before the services got English names has the old one.
		w, tagged := strings.CutPrefix(t, "arbetslast:")
		ok = ok || tagged && (w == workload || oldnames.Workload(w) == workload)
	}
	if !ok {
		return "", fmt.Errorf("the snapshot %s is not a backup of %s", id, workload)
	}
	return snaps[0].Paths[0], nil
}

// Restore restores a workload's data (see agentapi.RestoreRequest).
// Postgres is read back with psql and Samba AD with samba-tool when
// the container starts.
func (b *Backup) Restore(ctx context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error) {
	if err := validate(req.BackupRequest); err != nil {
		return agentapi.RestoreResult{}, err
	}
	if err := runtime.ValidateName(req.Workload); err != nil {
		return agentapi.RestoreResult{}, err
	}
	if !snapshotRE.MatchString(req.Snapshot) {
		return agentapi.RestoreResult{}, errors.New("give the snapshot's id")
	}
	b.mu.Lock()
	if b.status.State == agentapi.BackupRunning || b.restoring {
		b.mu.Unlock()
		return agentapi.RestoreResult{}, ErrBusy
	}
	b.restoring = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.restoring = false
		b.mu.Unlock()
	}()
	method := MethodFor(req.Workload)
	if method == agentapi.BackupSamba && req.Path != "" {
		return agentapi.RestoreResult{}, errors.New("the domain is only restored whole")
	}
	env, cleanup, err := b.environment(req.BackupRequest)
	if err != nil {
		return agentapi.RestoreResult{}, err
	}
	defer cleanup()
	src, err := b.snapshotPath(ctx, env, req.Snapshot, req.Workload)
	if err != nil {
		return agentapi.RestoreResult{}, err
	}
	dir := b.dataDir(req.Workload)
	stamp := time.Now().Format("2006-01-02-1504")
	log := b.log().With("workload", req.Workload, "snapshot", req.Snapshot)

	if method == agentapi.BackupPgDump {
		if req.Path != "" {
			return agentapi.RestoreResult{}, errors.New("the database is only restored whole")
		}
		// restic dump <id> /<name>.sql | podman exec -i <ctr> psql
		dump := exec.CommandContext(ctx, b.restic(), "dump", req.Snapshot, src)
		dump.Env = env
		psql := exec.CommandContext(ctx, b.container(), "exec", "-i", runtime.Prefix+req.Workload, "sh", "-c",
			`psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"`)
		pipe, err := dump.StdoutPipe()
		if err != nil {
			return agentapi.RestoreResult{}, err
		}
		psql.Stdin = pipe
		if err := dump.Start(); err != nil {
			return agentapi.RestoreResult{}, err
		}
		out, perr := psql.CombinedOutput()
		derr := dump.Wait()
		if err := errors.Join(derr, perr); err != nil {
			log.Warn("restore failed", "error", err, "output", lastLines(string(out), 5))
			return agentapi.RestoreResult{}, fmt.Errorf("restore the database: %v: %s", err, lastLines(string(out), 5))
		}
		log.Info("restore done", "target", "the database")
		return agentapi.RestoreResult{Target: "the database in " + runtime.Prefix + req.Workload}, nil
	}

	if req.Path != "" {
		sub, err := cleanSubPath(req.Path)
		if err != nil {
			return agentapi.RestoreResult{}, err
		}
		// \\files\ekonomi\Avtal becomes \\files\ekonomi\restored-<date>\Avtal.
		target := filepath.Join(dir, filepath.Dir(sub), "restored-"+stamp, filepath.Base(sub))
		if msg, err := b.resticEnv(ctx, env, "restore", req.Snapshot+":"+path.Join(src, sub), "--target", target); err != nil {
			_ = os.RemoveAll(filepath.Dir(target))
			if strings.Contains(msg, "not found") || strings.Contains(msg, "no such") {
				return agentapi.RestoreResult{}, fmt.Errorf("the folder %s does not exist in the snapshot", sub)
			}
			return agentapi.RestoreResult{}, fmt.Errorf("restic restore: %s", msg)
		}
		log.Info("restore done", "folder", sub, "target", target)
		return agentapi.RestoreResult{Target: target}, nil
	}

	// All of /data: stop, set aside, restore, start. When the whole company
	// is restored neither the container nor the data exists yet.
	ctr := runtime.Prefix + req.Workload
	// Samba AD: the domain is set aside and the backup is put in /data/aterstall,
	// where the service reads it back with samba-tool when it starts.
	// The shares in /data are not touched.
	live := dir
	if method == agentapi.BackupSamba {
		live = filepath.Join(dir, "samba")
		dir = filepath.Join(dir, sambaRestoreDir)
		if err := os.RemoveAll(dir); err != nil {
			return agentapi.RestoreResult{}, err
		}
	}
	exists := true
	if b.Runtime != nil {
		if _, err := b.Runtime.Get(ctx, req.Workload); errors.Is(err, runtime.ErrNotFound) {
			exists = false
		}
	}
	if exists {
		if msg, err := b.exec(ctx, b.container(), "stop", ctr); err != nil {
			return agentapi.RestoreResult{}, fmt.Errorf("stoppa %s: %s", ctr, msg)
		}
	}
	start := func() {
		if !exists {
			return
		}
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if msg, err := b.exec(sctx, b.container(), "start", ctr); err != nil {
			log.Error("could not start the workload after the restore", "error", msg)
		}
	}
	prev := live + ".fore-aterstallning-" + stamp
	if err := os.Rename(live, prev); errors.Is(err, os.ErrNotExist) {
		prev = ""
	} else if err != nil {
		start()
		return agentapi.RestoreResult{}, err
	}
	undo := func() {
		if prev != "" {
			_ = os.Rename(prev, live)
		}
		start()
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		undo()
		return agentapi.RestoreResult{}, err
	}
	tmp := dir + ".aterstalls"
	_ = os.RemoveAll(tmp)
	if msg, err := b.resticEnv(ctx, env, "restore", req.Snapshot+":"+src, "--target", tmp); err != nil {
		_ = os.RemoveAll(tmp)
		undo()
		return agentapi.RestoreResult{}, fmt.Errorf("restic restore: %s", msg)
	}
	if err := os.Rename(tmp, dir); err != nil {
		undo()
		return agentapi.RestoreResult{}, err
	}
	start()
	log.Info("restore done", "target", dir, "previous", prev)
	return agentapi.RestoreResult{Target: dir, Previous: prev}, nil
}

func (b *Backup) resticEnv(ctx context.Context, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, b.restic(), args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return lastLines(string(out), 5), err
	}
	return "", nil
}
