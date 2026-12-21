package runtime

import (
	"context"
	"errors"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

type stubRuntime struct {
	Runtime
	calls *[]string
	err   error
}

func (s stubRuntime) Apply(_ context.Context, w agentapi.Workload) (agentapi.WorkloadStatus, error) {
	*s.calls = append(*s.calls, "apply "+w.Name)
	return agentapi.WorkloadStatus{Name: w.Name}, s.err
}

func (s stubRuntime) Remove(_ context.Context, name string) error {
	*s.calls = append(*s.calls, "remove "+name)
	return s.err
}

type stubFW struct {
	calls *[]string
	err   error
}

func (s stubFW) Set(_ context.Context, w agentapi.Workload) error {
	*s.calls = append(*s.calls, "öppna "+w.Name)
	return s.err
}

func (s stubFW) Remove(_ context.Context, name string) error {
	*s.calls = append(*s.calls, "stäng "+name)
	return nil
}

// Portarna öppnas innan tjänsten startar och stängs först när den är borta.
func TestFirewalledOrder(t *testing.T) {
	var calls []string
	f := Firewalled{Runtime: stubRuntime{calls: &calls}, FW: stubFW{calls: &calls}}
	ctx := context.Background()
	if _, err := f.Apply(ctx, agentapi.Workload{Name: "dns"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(ctx, "dns"); err != nil {
		t.Fatal(err)
	}
	want := []string{"öppna dns", "apply dns", "remove dns", "stäng dns"}
	if len(calls) != len(want) {
		t.Fatalf("%v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("%v, vill ha %v", calls, want)
		}
	}

	// Går brandväggen inte att ladda startas inte tjänsten.
	calls = nil
	f.FW = stubFW{calls: &calls, err: errors.New("nft saknas")}
	if _, err := f.Apply(ctx, agentapi.Workload{Name: "dns"}); err == nil || len(calls) != 1 {
		t.Fatalf("fel %v, anrop %v", err, calls)
	}
	// Misslyckas borttagningen ligger portarna kvar.
	calls = nil
	f = Firewalled{Runtime: stubRuntime{calls: &calls, err: errors.New("upptagen")}, FW: stubFW{calls: &calls}}
	if err := f.Remove(ctx, "dns"); err == nil || len(calls) != 1 {
		t.Fatalf("fel %v, anrop %v", err, calls)
	}
}
