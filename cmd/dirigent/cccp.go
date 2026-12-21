package main

import (
	"github.com/clbi/emergencycompany/internal/conductor/cccp"
)

// cccpDB is the CCCP server's database workload.
const cccpDB = cccp.DBWorkload

// cccp is the CCCP capability (ADR 0017), wired to the conductor.
func (env *Env) cccpCap() *cccp.Capability {
	return &cccp.Capability{Deps: capabilityDeps{env}, Local: env.CCCP}
}
