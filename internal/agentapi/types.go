// Package agentapi definierar API:t mellan dirigent och värdagent: HTTP med
// JSON över ömsesidig TLS (se ADR 0002), och en klient för dirigenten.
package agentapi

// Kind är typen av arbetslast.
type Kind string

// Typer av arbetslast.
const (
	Container Kind = "container"
	VM        Kind = "vm"
)

// Port publicerar en port från arbetslasten på värden.
type Port struct {
	Host      int    `json:"host"`
	Container int    `json:"container"`
	Protocol  string `json:"protocol,omitempty"` // tcp (standard) eller udp
}

// Volume monterar en katalog på värden i en container.
type Volume struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

// Workload beskriver en tjänst som ska köras på värden. Att skicka samma
// Workload igen är ofarligt (idempotent).
type Workload struct {
	Name  string `json:"name"`
	Kind  Kind   `json:"kind"`
	Image string `json:"image,omitempty"` // containerimage, eller sökväg till qcow2-disk för VM

	// Service kör en av de inbyggda tjänsterna (ec-svc <Service>) från värdens
	// rotkatalog för tjänster, i stället för en containerimage. Det kräver
	// varken registry eller internet (se ADR 0005).
	Service string `json:"service,omitempty"`
	// Files skrivs av värdagenten och monteras skrivskyddat på /etc/ec i
	// containern. Nycklarna är filnamn utan kataloger.
	Files map[string]string `json:"files,omitempty"`
	// Data ger containern en beständig katalog på /data.
	Data bool `json:"data,omitempty"`

	// Container
	Env          map[string]string `json:"env,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Ports        []Port            `json:"ports,omitempty"`
	Volumes      []Volume          `json:"volumes,omitempty"`
	HostNetwork  bool              `json:"hostNetwork,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	// IPForward slår på IPv4-forwarding på värden innan containern startar
	// (för brandvägg och router). Kräver HostNetwork.
	IPForward bool `json:"ipForward,omitempty"`

	// VM
	MemoryMB int    `json:"memoryMB,omitempty"`
	CPUs     int    `json:"cpus,omitempty"`
	Bridge   string `json:"bridge,omitempty"`
}

// State är en arbetslasts tillstånd.
type State string

// Tillstånd för arbetslaster.
const (
	Running State = "running"
	Stopped State = "stopped"
	Missing State = "missing"
)

// WorkloadStatus är en arbetslasts aktuella tillstånd.
type WorkloadStatus struct {
	Name   string `json:"name"`
	Kind   Kind   `json:"kind"`
	Image  string `json:"image,omitempty"`
	State  State  `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// HostInfo beskriver värden.
type HostInfo struct {
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	CPUs     int    `json:"cpus"`
	MemoryMB int    `json:"memoryMB"`
	Kinds    []Kind `json:"kinds"` // vilka typer av arbetslast värden kan köra
}

// Error är ett felsvar från värdagenten.
type Error struct {
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }
