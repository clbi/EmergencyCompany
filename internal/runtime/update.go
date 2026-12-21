package runtime

// Updates of the containers in operation (ADR 0021): the images are fetched
// again with the same tag, and the conductor restarts the containers that have a
// newer image or a newer ec-svc in the maintenance window.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// specFile is the workload's latest specification, which Restart recreates
// the container with. It can contain passwords and is only read by root.
const specFile = "arbetslast.json"

func (c *Containers) saveSpec(w agentapi.Workload) error {
	dir := filepath.Join(c.dataRoot(), w.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, specFile+".ny")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, specFile))
}

func (c *Containers) loadSpec(name string) (agentapi.Workload, error) {
	var w agentapi.Workload
	b, err := os.ReadFile(filepath.Join(c.dataRoot(), name, specFile))
	if err != nil {
		return w, err
	}
	return w, json.Unmarshal(b, &w)
}

// Pull fetches the images that the workloads use again, with the same
// tag (for example postgres:16-alpine gets the next 16.x). It gives the
// images that changed. Without internet it fails and nothing changes.
func (c *Containers) Pull(ctx context.Context) ([]string, error) {
	list, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	refs := map[string]bool{}
	for _, s := range list {
		if w, err := c.loadSpec(s.Name); err == nil && w.Image != "" {
			refs[w.Image] = true
		}
	}
	var changed []string
	var errs []error
	for _, ref := range sortedKeys(refs) {
		before, _ := c.imageID(ctx, ref)
		if _, err := c.run(ctx, "pull", "-q", ref); err != nil {
			errs = append(errs, fmt.Errorf("download %s: %w", ref, err))
			continue
		}
		if after, err := c.imageID(ctx, ref); err == nil && after != before {
			changed = append(changed, ref)
		}
	}
	return changed, errors.Join(errs...)
}

func (c *Containers) imageID(ctx context.Context, ref string) (string, error) {
	out, err := c.run(ctx, "image", "inspect", "--format", "{{.Id}}", ref)
	return strings.TrimSpace(string(out)), err
}

// Pending gives the workloads that need to be restarted to get a newer
// image or a newer ec-svc than the one they started with.
func (c *Containers) Pending(ctx context.Context) ([]string, error) {
	list, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	var svcTime time.Time
	if fi, err := os.Stat(filepath.Join(c.rootfs(), "ec-svc")); err == nil {
		svcTime = fi.ModTime()
	}
	var out []string
	for _, s := range list {
		w, err := c.loadSpec(s.Name)
		if err != nil {
			continue
		}
		info, err := c.run(ctx, "inspect", "--type", "container", "--format", "{{.Image}}|{{.State.StartedAt.Unix}}", Prefix+s.Name)
		if err != nil {
			continue
		}
		f := strings.SplitN(strings.TrimSpace(string(info)), "|", 2)
		if len(f) != 2 {
			continue
		}
		started, _ := strconv.ParseInt(f[1], 10, 64)
		pending := false
		if w.Service != "" && !svcTime.IsZero() && started > 0 && svcTime.Unix() > started {
			pending = true
		}
		if w.Image != "" {
			if id, err := c.imageID(ctx, w.Image); err == nil && id != "" && id != f[0] {
				pending = true
			}
		}
		if pending {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

// Restart recreates the container with its latest specification, so that it
// gets the newest image and ec-svc. Data in /data remains.
func (c *Containers) Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	w, err := c.loadSpec(name)
	if err != nil {
		if _, gerr := c.Get(ctx, name); gerr != nil {
			return agentapi.WorkloadStatus{}, gerr
		}
		// Created by an older host agent: just restart.
		if _, err := c.run(ctx, "restart", Prefix+name); err != nil {
			return agentapi.WorkloadStatus{}, err
		}
		return c.Get(ctx, name)
	}
	if _, err := c.run(ctx, "rm", "-f", Prefix+name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return c.Apply(ctx, w)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
