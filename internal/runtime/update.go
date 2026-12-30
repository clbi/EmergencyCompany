package runtime

// Updates of the containers in operation (ADR 0021): the images are fetched
// again with the same tag, and the conductor restarts the containers that have a
// newer image or a newer ec-svc in the maintenance window.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
// images it looked at and last, without an image, the workloads that only run our
// own programs. Without internet it fails and nothing changes.
func (c *Containers) Pull(ctx context.Context) ([]agentapi.ImageCheck, error) {
	list, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	refs := map[string][]string{} // image: workloads
	specs := map[string]agentapi.Workload{}
	for _, s := range list {
		if w, err := c.loadSpec(s.Name); err == nil {
			refs[w.Image] = append(refs[w.Image], s.Name)
			if w.Image != "" && specs[w.Image].RegistryAuth == nil {
				specs[w.Image] = w
			}
		}
	}
	var out []agentapi.ImageCheck
	var errs []error
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		if ref == "" {
			continue
		}
		check := agentapi.ImageCheck{Image: ref, Workloads: refs[ref]}
		before, _ := c.imageID(ctx, ref)
		if err := c.pull(ctx, specs[ref]); err != nil {
			errs = append(errs, err)
			check.Error = err.Error()
		} else if after, err := c.imageID(ctx, ref); err == nil && after != before {
			check.Changed = true
		}
		out = append(out, check)
	}
	if own := refs[""]; len(own) > 0 {
		out = append(out, agentapi.ImageCheck{Workloads: own})
	}
	return out, errors.Join(errs...)
}

// pull fetches the workload's image, with its sign-in if it has one. The
// sign-in is only on disk while the image is pulled.
func (c *Containers) pull(ctx context.Context, w agentapi.Workload) error {
	args := []string{"pull", "-q"}
	if a := w.RegistryAuth; a != nil {
		dir, err := os.MkdirTemp("", "ec-registry-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		b, err := json.Marshal(map[string]any{"auths": map[string]any{
			a.Registry: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(a.Username + ":" + a.Password))}}})
		if err != nil {
			return err
		}
		p := filepath.Join(dir, "auth.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
		args = append(args, "--authfile", p)
	}
	if _, err := c.run(ctx, append(args, w.Image)...); err != nil {
		return fmt.Errorf("download %s: %w", w.Image, err)
	}
	return nil
}

// Update pulls the workload's image again and recreates the container with it.
// If the image cannot be pulled the container keeps running as it is.
func (c *Containers) Update(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	if _, err := c.Get(ctx, name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	w, err := c.loadSpec(name)
	if err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	if w.Image != "" {
		if err := c.pull(ctx, w); err != nil {
			return agentapi.WorkloadStatus{}, err
		}
	}
	return c.Restart(ctx, name)
}

func (c *Containers) imageID(ctx context.Context, ref string) (string, error) {
	out, err := c.run(ctx, "image", "inspect", "--format", "{{.Id}}", ref)
	return strings.TrimSpace(string(out)), err
}

// StartAll starts the containers that have stopped, as podman-restart.service
// does when the machine starts. Every workload should be running, so one that has
// stopped did so together with the host agent. Containers that run are left alone.
func (c *Containers) StartAll(ctx context.Context) error {
	_, err := c.run(ctx, "start", "--all", "--filter", "restart-policy=always", "--filter", "label="+labelManaged+"=true")
	return err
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
	if _, err := c.run(ctx, "rm", "-f", "-v", Prefix+name); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return c.Apply(ctx, w)
}
