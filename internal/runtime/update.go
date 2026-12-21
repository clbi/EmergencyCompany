package runtime

// Uppdateringar av containrarna i drift (ADR 0021): avbilderna hämtas på
// nytt med samma tagg, och dirigenten startar om de containrar som har en
// nyare avbild eller en nyare ec-svc i underhållsfönstret.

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

// specFile är arbetslastens senaste specifikation, som Restart skapar om
// containern med. Den kan innehålla lösenord och läses bara av root.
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

// Pull hämtar avbilderna som arbetslasterna använder på nytt, med samma
// tagg (till exempel postgres:16-alpine får nästa 16.x). Den ger de
// avbilder som ändrats. Utan internet misslyckas den och inget ändras.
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

// Pending ger de arbetslaster som behöver startas om för att få en nyare
// avbild eller en nyare ec-svc än den de startade med.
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

// Restart skapar om containern med dess senaste specifikation, så att den
// får den nyaste avbilden och ec-svc. Data på /data ligger kvar.
func (c *Containers) Restart(ctx context.Context, name string) (agentapi.WorkloadStatus, error) {
	w, err := c.loadSpec(name)
	if err != nil {
		if _, gerr := c.Get(ctx, name); gerr != nil {
			return agentapi.WorkloadStatus{}, gerr
		}
		// Skapad av en äldre värdagent: starta bara om.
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
