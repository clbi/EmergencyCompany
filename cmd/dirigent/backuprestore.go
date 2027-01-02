package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/oldnames"
)

// snapshot is a snapshot the Backup page shows.
type snapshot struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Host     string    `json:"host"`
	Workload string    `json:"workload"`
}

// snapshots lists the snapshots on the inserted backup disk.
func (env *Env) snapshots(ctx context.Context) ([]snapshot, error) {
	var out []byte
	err := env.withRestic(ctx, func(repo string, environ, flags []string) error {
		cmd := exec.CommandContext(ctx, "restic", append(append([]string{"-r", repo}, flags...), "snapshots", "--json")...)
		cmd.Env = append(os.Environ(), environ...)
		var err error
		out, err = cmd.Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return fmt.Errorf("restic snapshots: %s", strings.TrimSpace(string(ee.Stderr)))
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID       string    `json:"id"`
		Time     time.Time `json:"time"`
		Hostname string    `json:"hostname"`
		Tags     []string  `json:"tags"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	list := make([]snapshot, 0, len(raw))
	for _, r := range raw {
		s := snapshot{ID: r.ID, Time: r.Time, Host: r.Hostname}
		for _, t := range r.Tags {
			if w, ok := strings.CutPrefix(t, "arbetslast:"); ok {
				s.Workload = oldnames.Workload(w)
			}
		}
		if s.Workload != "" {
			list = append(list, s)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Time.After(list[j].Time) })
	return list, nil
}

type restoreRequest struct {
	Host     string `json:"host"`
	Workload string `json:"workload"`
	Snapshot string `json:"snapshot"`
	Path     string `json:"path,omitempty"`
}

// restoreAPI is the restore of folders and services from the Backup page.
func (r *backupRunner) restoreAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/backup/ogonblicksbilder", func(w http.ResponseWriter, req *http.Request) {
		if !r.enabled() {
			httpjson.Write(w, http.StatusConflict, map[string]string{"error": "the backup store is not deployed yet"})
			return
		}
		list, err := r.env.snapshots(req.Context())
		if err != nil {
			httpjson.Write(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, list)
	})
	mux.HandleFunc("POST /api/backup/aterstall", func(w http.ResponseWriter, req *http.Request) {
		var rr restoreRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 4<<10)).Decode(&rr); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		res, err := r.restore(req.Context(), rr)
		if err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, res)
	})
	return mux
}

// restore asks the host to restore a workload.
func (r *backupRunner) restore(ctx context.Context, rr restoreRequest) (agentapi.RestoreResult, error) {
	if rr.Host == conductorWorkload {
		return agentapi.RestoreResult{}, errors.New("the conductor's state is restored when the conductor is installed from the USB stick (Restore from backup)")
	}
	if !r.enabled() {
		return agentapi.RestoreResult{}, errors.New("the backup store is not deployed yet")
	}
	c, err := r.env.Hosts.Client(rr.Host)
	if err != nil {
		return agentapi.RestoreResult{}, err
	}
	breq, err := r.request()
	if err != nil {
		return agentapi.RestoreResult{}, err
	}
	if breq.Cert, breq.Key, err = r.env.companyClientCertFor(ctx, rr.Host); err != nil {
		return agentapi.RestoreResult{}, err
	}
	r.log.Info("restore requested", "host", rr.Host, "workload", rr.Workload, "snapshot", rr.Snapshot, "folder", rr.Path)
	res, err := c.Restore(ctx, agentapi.RestoreRequest{BackupRequest: breq, Workload: rr.Workload, Snapshot: rr.Snapshot, Path: rr.Path})
	if err != nil {
		r.log.Warn("restore failed", "host", rr.Host, "workload", rr.Workload, "error", err)
		return res, err
	}
	r.log.Info("restore done", "host", rr.Host, "workload", rr.Workload, "target", res.Target)
	return res, nil
}
