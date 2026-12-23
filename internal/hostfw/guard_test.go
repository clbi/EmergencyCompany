package hostfw

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestGuard(t *testing.T) {
	var loaded []string
	g := &Guard{StatePath: filepath.Join(t.TempDir(), "guard.json"), Run: func(_ context.Context, r string) error {
		loaded = append(loaded, r)
		return nil
	}}
	ctx := context.Background()
	if err := g.Apply(ctx); err != nil || len(loaded) != 0 {
		t.Fatalf("nothing saved: %v %v", err, loaded)
	}
	for _, bad := range []agentapi.Guard{{Addresses: []string{"10.20.0.10"}}, {Addresses: []string{"10.20.0.10; flush ruleset"}, From: []string{"10.20.0.25"}}} {
		if err := g.Set(ctx, bad); err == nil {
			t.Fatalf("%+v was accepted", bad)
		}
	}
	if err := g.Set(ctx, agentapi.Guard{Addresses: []string{"10.20.0.10", "10.20.0.12"}, From: []string{"10.20.0.25"}}); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(ctx); err != nil || len(loaded) != 2 || loaded[0] != loaded[1] ||
		!strings.Contains(loaded[0], "ip daddr { 10.20.0.10, 10.20.0.12 } tcp dport 443 ip saddr != { 10.20.0.25 } reject") {
		t.Fatalf("%v %v", err, loaded)
	}
	// Turned off, also after a restart.
	if err := g.Set(ctx, agentapi.Guard{}); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(ctx); err != nil || strings.Contains(loaded[3], "chain") {
		t.Fatalf("%v %v", err, loaded[3])
	}
}
