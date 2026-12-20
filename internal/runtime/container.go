package runtime

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

const (
	labelManaged = "se.emergencycompany.managed"
	labelSpec    = "se.emergencycompany.spec"
)

// Containers kör containrar med podman- eller docker-kommandoraden.
type Containers struct {
	// Binary är "podman" (standard) eller "docker".
	Binary string
	Run    Runner
}

func (c *Containers) bin() string {
	if c.Binary == "" {
		return "podman"
	}
	return c.Binary
}

func (c *Containers) run(ctx context.Context, args ...string) ([]byte, error) {
	r := c.Run
	if r == nil {
		r = Exec
	}
	return r(ctx, c.bin(), args...)
}

// Apply skapar containern, eller skapar om den om specifikationen ändrats.
func (c *Containers) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if w.Image == "" {
		return agentapi.WorkloadStatus{}, fmt.Errorf("image saknas")
	}
	hash := specHash(w)
	out, err := c.run(ctx, "inspect", "--type", "container", "--format",
		`{{index .Config.Labels "`+labelSpec+`"}} {{.State.Running}}`, Prefix+w.Name)
	if err == nil {
		f := strings.Fields(string(out))
		if len(f) == 2 && f[0] == hash {
			if f[1] != "true" {
				if _, err := c.run(ctx, "start", Prefix+w.Name); err != nil {
					return agentapi.WorkloadStatus{}, err
				}
			}
			return c.Get(ctx, w.Name)
		}
		if _, err := c.run(ctx, "rm", "-f", Prefix+w.Name); err != nil {
			return agentapi.WorkloadStatus{}, err
		}
	}
	if _, err := c.run(ctx, runArgs(w, hash)...); err != nil {
		return agentapi.WorkloadStatus{}, err
	}
	return c.Get(ctx, w.Name)
}

func runArgs(w agentapi.Workload, hash string) []string {
	args := []string{"run", "-d", "--name", Prefix + w.Name,
		"--restart", "always",
		"--label", labelManaged + "=true",
		"--label", labelSpec + "=" + hash,
		"--hostname", w.Name,
	}
	if w.HostNetwork {
		args = append(args, "--network", "host")
	}
	keys := make([]string, 0, len(w.Env))
	for k := range w.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+w.Env[k])
	}
	for _, p := range w.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		args = append(args, "-p", fmt.Sprintf("%d:%d/%s", p.Host, p.Container, proto))
	}
	for _, v := range w.Volumes {
		m := v.Host + ":" + v.Container
		if v.ReadOnly {
			m += ":ro"
		}
		args = append(args, "-v", m)
	}
	for _, cap := range w.Capabilities {
		args = append(args, "--cap-add", cap)
	}
	args = append(args, w.Image)
	return append(args, w.Args...)
}

// Get hämtar containerns tillstånd.
func (c *Containers) Get(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	out, err := c.run(ctx, "inspect", "--type", "container", "--format",
		`{{index .Config.Labels "`+labelManaged+`"}}|{{.Config.Image}}|{{.State.Status}}`, Prefix+name)
	if err != nil {
		return agentapi.WorkloadStatus{}, ErrNotFound
	}
	f := strings.SplitN(strings.TrimSpace(string(out)), "|", 3)
	if len(f) != 3 || f[0] != "true" {
		return agentapi.WorkloadStatus{}, ErrNotFound
	}
	return status(name, f[1], f[2]), nil
}

func status(name, image, state string) agentapi.WorkloadStatus {
	s := agentapi.WorkloadStatus{Name: name, Kind: agentapi.Container, Image: image, Detail: state}
	if state == "running" {
		s.State = agentapi.Running
	} else {
		s.State = agentapi.Stopped
	}
	return s
}

// List listar värdagentens containrar.
func (c *Containers) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	out, err := c.run(ctx, "ps", "-a", "--filter", "label="+labelManaged+"=true",
		"--format", "{{.Names}}|{{.Image}}|{{.State}}")
	if err != nil {
		return nil, err
	}
	var list []agentapi.WorkloadStatus
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.SplitN(line, "|", 3)
		if len(f) != 3 || !strings.HasPrefix(f[0], Prefix) {
			continue
		}
		list = append(list, status(strings.TrimPrefix(f[0], Prefix), f[1], f[2]))
	}
	return list, nil
}

// Remove tar bort containern.
func (c *Containers) Remove(ctx context.Context, name string) error {
	if _, err := c.Get(ctx, name); err != nil {
		return err
	}
	_, err := c.run(ctx, "rm", "-f", Prefix+name)
	return err
}
