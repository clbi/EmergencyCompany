package vardbackup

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
	"github.com/clbi/emergencycompany/internal/runtime"
)

// sambaRestoreDir är sambaad.RestoreDir: där tjänsten letar efter en backup
// att läsa tillbaka.
const sambaRestoreDir = "aterstall"

var snapshotRE = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// cleanSubPath kontrollerar en mapp under /data.
func cleanSubPath(p string) (string, error) {
	p = strings.Trim(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	if p == "" || p == "." {
		return "", errors.New("ange en mapp")
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", errors.New("ogiltig mapp")
		}
	}
	return p, nil
}

// snapshotPath är sökvägen som ögonblicksbilden tog backup av, och
// kontrollerar att den hör till arbetslasten.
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
		return "", fmt.Errorf("ögonblicksbilden %s finns inte", id)
	}
	ok := false
	for _, t := range snaps[0].Tags {
		ok = ok || t == "arbetslast:"+workload
	}
	if !ok {
		return "", fmt.Errorf("ögonblicksbilden %s är inte en backup av %s", id, workload)
	}
	return snaps[0].Paths[0], nil
}

// Restore återställer en arbetslasts data (se agentapi.RestoreRequest).
// Postgres läses tillbaka med psql och Samba AD med samba-tool när
// containern startar.
func (b *Backup) Restore(ctx context.Context, req agentapi.RestoreRequest) (agentapi.RestoreResult, error) {
	if err := validate(req.BackupRequest); err != nil {
		return agentapi.RestoreResult{}, err
	}
	if err := runtime.ValidateName(req.Workload); err != nil {
		return agentapi.RestoreResult{}, err
	}
	if !snapshotRE.MatchString(req.Snapshot) {
		return agentapi.RestoreResult{}, errors.New("ange ögonblicksbildens id")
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
		return agentapi.RestoreResult{}, errors.New("domänen återställs bara hel")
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
	log := b.log().With("arbetslast", req.Workload, "ogonblicksbild", req.Snapshot)

	if method == agentapi.BackupPgDump {
		if req.Path != "" {
			return agentapi.RestoreResult{}, errors.New("databasen återställs bara hel")
		}
		// restic dump <id> /<namn>.sql | podman exec -i <ctr> psql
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
			log.Warn("återställning misslyckades", "fel", err, "utdata", lastLines(string(out), 5))
			return agentapi.RestoreResult{}, fmt.Errorf("återställ databasen: %v: %s", err, lastLines(string(out), 5))
		}
		log.Info("återställning klar", "mal", "databasen")
		return agentapi.RestoreResult{Target: "databasen i " + runtime.Prefix + req.Workload}, nil
	}

	if req.Path != "" {
		sub, err := cleanSubPath(req.Path)
		if err != nil {
			return agentapi.RestoreResult{}, err
		}
		// \\filer\ekonomi\Avtal blir \\filer\ekonomi\återställt-<datum>\Avtal.
		target := filepath.Join(dir, filepath.Dir(sub), "återställt-"+stamp, filepath.Base(sub))
		if msg, err := b.resticEnv(ctx, env, "restore", req.Snapshot+":"+path.Join(src, sub), "--target", target); err != nil {
			_ = os.RemoveAll(filepath.Dir(target))
			if strings.Contains(msg, "not found") || strings.Contains(msg, "no such") {
				return agentapi.RestoreResult{}, fmt.Errorf("mappen %s finns inte i ögonblicksbilden", sub)
			}
			return agentapi.RestoreResult{}, fmt.Errorf("restic restore: %s", msg)
		}
		log.Info("återställning klar", "mapp", sub, "mal", target)
		return agentapi.RestoreResult{Target: target}, nil
	}

	// Hela /data: stoppa, spara undan, återställ, starta. När hela företaget
	// återställs finns varken containern eller datan än.
	ctr := runtime.Prefix + req.Workload
	// Samba AD: domänen sparas undan och backupen läggs i /data/aterstall,
	// där tjänsten läser tillbaka den med samba-tool när den startar.
	// Utdelningarna i /data rörs inte.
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
			log.Error("kunde inte starta arbetslasten efter återställning", "fel", msg)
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
	log.Info("återställning klar", "mal", dir, "tidigare", prev)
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
