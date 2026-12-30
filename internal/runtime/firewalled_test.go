package runtime

import (
	"context"
	"errors"
	"strings"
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
	*s.calls = append(*s.calls, "open "+w.Name)
	return s.err
}

func (s stubFW) Remove(_ context.Context, name string) error {
	*s.calls = append(*s.calls, "close "+name)
	return nil
}

// The ports are opened before the service starts and closed only when it is gone.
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
	want := []string{"open dns", "apply dns", "remove dns", "close dns"}
	if len(calls) != len(want) {
		t.Fatalf("%v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("%v, vill ha %v", calls, want)
		}
	}

	// If the firewall cannot be loaded, the service is not started.
	calls = nil
	f.FW = stubFW{calls: &calls, err: errors.New("nft missing")}
	if _, err := f.Apply(ctx, agentapi.Workload{Name: "dns"}); err == nil || len(calls) != 1 {
		t.Fatalf("error %v, calls %v", err, calls)
	}
	// Misslyckas borttagningen ligger portarna kvar.
	calls = nil
	f = Firewalled{Runtime: stubRuntime{calls: &calls, err: errors.New("upptagen")}, FW: stubFW{calls: &calls}}
	if err := f.Remove(ctx, "dns"); err == nil || len(calls) != 1 {
		t.Fatalf("error %v, calls %v", err, calls)
	}
}

// A host with a firewall can still recreate workloads and pull images, which
// the maintenance window and the Apps page need.
func TestFirewalledRestart(t *testing.T) {
	ctx := context.Background()
	f := Firewalled{Runtime: restartRuntime{}}
	if st, err := f.Restart(ctx, "dns"); err != nil || st.Name != "dns restarted" {
		t.Fatalf("%+v %v", st, err)
	}
	if st, err := f.Update(ctx, "dns"); err != nil || st.Name != "dns updated" {
		t.Fatalf("%+v %v", st, err)
	}
	f.Runtime = stubRuntime{}
	if _, err := f.Restart(ctx, "dns"); err == nil {
		t.Fatal("a runtime that cannot restart did")
	}
}

type restartRuntime struct{ stubRuntime }

func (restartRuntime) Restart(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{Name: n + " restarted"}, nil
}

func (restartRuntime) Update(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{Name: n + " updated"}, nil
}

// The ports of the workload with the old name are closed when the one with the
// new name has taken over (ADR 0053).
func TestFirewalledOldName(t *testing.T) {
	var calls []string
	f := Firewalled{Runtime: stubRuntime{calls: &calls}, FW: stubFW{calls: &calls}}
	if _, err := f.Apply(context.Background(), agentapi.Workload{Name: "vault"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, ", "); got != "open vault, apply vault, close valv" {
		t.Fatal(got)
	}
}
