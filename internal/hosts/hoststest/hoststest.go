// Package hoststest puts host agents with fake runtimes behind a
// hosts.Registry, in memory, for the conductor's tests.
package hoststest

import (
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/hostagent"
)

// Pair runs a host agent with rt and opts in this process and pairs it in reg
// under name. info may be nil; the host then reports only its name.
func Pair(t testing.TB, reg *hosts.Registry, name string, rt runtime.Runtime, info func() agentapi.HostInfo, opts ...hostagent.Option) {
	t.Helper()
	if info == nil {
		info = func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: name} }
	}
	if err := reg.AddInProcess(name, hostagent.Handler(rt, info, nil, opts...)); err != nil {
		t.Fatal(err)
	}
}
