package runtime

import (
	"context"
	"fmt"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Firewall är värdens brandvägg (hostfw), som ska veta vilka portar
// arbetslasterna behöver (ADR 0016).
type Firewall interface {
	Set(ctx context.Context, w agentapi.Workload) error
	Remove(ctx context.Context, name string) error
}

// Firewalled håller värdens brandvägg i takt med arbetslasterna. Portarna
// öppnas innan arbetslasten startas och stängs när den tas bort.
type Firewalled struct {
	Runtime
	FW Firewall
}

// Apply implementerar Runtime.
func (f Firewalled) Apply(ctx context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	if err := f.FW.Set(ctx, w); err != nil {
		return agentapi.WorkloadStatus{}, fmt.Errorf("värdens brandvägg: %w", err)
	}
	return f.Runtime.Apply(ctx, w)
}

// Remove implementerar Runtime.
func (f Firewalled) Remove(ctx context.Context, name string) error {
	if err := f.Runtime.Remove(ctx, name); err != nil {
		return err
	}
	return f.FW.Remove(ctx, name)
}

// Logs skickar vidare till den inre runtimen.
func (f Firewalled) Logs(ctx context.Context, name string, lines int) (string, error) {
	lr, ok := f.Runtime.(LogReader)
	if !ok {
		return "", ErrNoLogs
	}
	return lr.Logs(ctx, name, lines)
}
