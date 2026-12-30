// Package oldnames knows the Swedish names that our own services had before
// they became English (ADR 0053). An environment that was deployed with them
// has them in the hosts' directories, the conductor's state, company.yaml and
// the backups. They are translated when they are read, and a host takes over a
// workload's data when it gets the workload under its new name.
package oldnames

// workloads are the old names of workloads and of services in ec-svc.
var workloads = map[string]string{
	"backuplager": "backupstore",
	"brandvagg":   "firewall",
	"filserver":   "fileserver",
	"klient":      "clientmgmt",
	"valv":        "vault",
}

// services are the old names of plan steps and of services in company.yaml.
var services = map[string]string{
	"backuplager":     "backupstore",
	"chatt":           "chat",
	"filserver":       "fileserver",
	"klienthantering": "clientmgmt",
	"valv":            "vault",
}

// Workload gives today's name for a workload or a service in ec-svc.
func Workload(name string) string { return current(workloads, name) }

// Service gives today's name for a plan step or a service in company.yaml.
func Service(name string) string { return current(services, name) }

func current(names map[string]string, name string) string {
	if n, ok := names[name]; ok {
		return n
	}
	return name
}

// WorkloadBefore gives the name that the workload had before, or empty.
func WorkloadBefore(name string) string {
	for o, n := range workloads {
		if n == name {
			return o
		}
	}
	return ""
}
