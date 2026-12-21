package hoststest

import (
	"context"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
)

// A host paired in memory is reached through the registry like any other.
func TestPairInMemory(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	Pair(t, reg, "vard1", nil, func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: "vard1", CPUs: 2} })
	c, err := reg.Client("vard1")
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.Info(context.Background())
	if err != nil || info.Hostname != "vard1" || info.CPUs != 2 {
		t.Fatalf("%+v %v", info, err)
	}
	if p, ok := reg.Primary(); !ok || p.Name != "vard1" {
		t.Fatalf("primary %+v", p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Info(ctx); err == nil {
		t.Fatal("a cancelled request should fail")
	}
}
