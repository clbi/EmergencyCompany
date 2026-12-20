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
	// HostIP begränsar porten till en av värdens adresser; tom betyder alla.
	HostIP    string `json:"hostIP,omitempty"`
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
	// varken registry eller internet (se ADR 0005). Anges även Image körs
	// tjänsten i den avbilden, med ec-svc inmonterad på /ec-svc, för tjänster
	// som behöver andra program (till exempel Samba).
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
	// Network kopplar containern till ett eget podman-nät där containrarna
	// når varandra med namn (ec-<namn>). Nätet skapas vid behov.
	Network string `json:"network,omitempty"`
	// Owner är UID som äger /etc/ec och /data, för images som inte kör
	// som root (till exempel Mattermost).
	Owner int `json:"owner,omitempty"`
	// Hosts läggs till i containerns /etc/hosts (namn -> adress), för namn
	// i företagets domän som värdens egen DNS inte känner till.
	Hosts map[string]string `json:"hosts,omitempty"`
	// Devices är enheter från värden, till exempel /dev/net/tun.
	Devices []string `json:"devices,omitempty"`

	// VM
	MemoryMB int    `json:"memoryMB,omitempty"`
	CPUs     int    `json:"cpus,omitempty"`
	Bridge   string `json:"bridge,omitempty"`
	// DiskGB skapar en ny tom disk när Image är tom.
	DiskGB int `json:"diskGB,omitempty"`
	// InstallISO installerar VM:en från en ISO på värden (till exempel
	// Windows-mediet) i stället för att starta en färdig disk.
	InstallISO string `json:"installISO,omitempty"`
	// InstallFiles läggs på en extra cd-skiva, till exempel autounattend.xml.
	InstallFiles map[string]string `json:"installFiles,omitempty"`
	// Windows ger UEFI med Secure Boot, TPM 2.0 och enheter som Windows har
	// drivrutiner för (SATA och e1000e).
	Windows bool `json:"windows,omitempty"`
	// MAC är nätverkskortets adress, till exempel för en fast DHCP-adress.
	MAC string `json:"mac,omitempty"`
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
	// Restarts är hur många gånger containern startats om efter att ha
	// avslutats. Ökar den kraschar tjänsten.
	Restarts int `json:"restarts,omitempty"`
}

// Logs är en arbetslasts senaste loggrader (GET /v1/workloads/{namn}/logs).
type Logs struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// HostInfo beskriver värden.
type HostInfo struct {
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	CPUs     int    `json:"cpus"`
	MemoryMB int    `json:"memoryMB"`
	Kinds    []Kind `json:"kinds"` // vilka typer av arbetslast värden kan köra
	// Interfaces är fysiska kort och bryggor.
	Interfaces []Interface `json:"interfaces,omitempty"`
	// Nameservers är värdens DNS-servrar (till exempel från internetleverantören).
	Nameservers []string `json:"nameservers,omitempty"`
}

// Interface är ett nätverkskort på värden.
type Interface struct {
	Name         string   `json:"name"`
	MAC          string   `json:"mac,omitempty"`
	Addresses    []string `json:"addresses,omitempty"` // IPv4 med prefix
	Up           bool     `json:"up"`
	DefaultRoute bool     `json:"defaultRoute,omitempty"`
}

// Logging talar om var värden ska skicka sina loggar (socd) och med vilket
// klientcertifikat. Alla fält är PEM utom adresserna.
type Logging struct {
	// Address är socd:s syslog-mottagning, till exempel 10.20.0.15:6514.
	Address string `json:"address"`
	// ServerName är namnet i socd:s servercertifikat.
	ServerName string `json:"serverName"`
	CA         string `json:"ca"`
	Cert       string `json:"cert"`
	Key        string `json:"key"`
}

// CCCP är var värden ska skicka sina CCCP-rapporter (PUT /v1/cccp, ADR 0017).
type CCCP struct {
	// Server är CCCP-serverns adress, till exempel https://cccp.exempel.se.
	Server string `json:"server"`
	// Token är serverns registreringstoken.
	Token string `json:"token"`
	// CA är företagets CA (PEM).
	CA string `json:"ca"`
	// Address är serverns IP-adress, som värden lägger i /etc/hosts.
	Address string `json:"address,omitempty"`
}

// Error är ett felsvar från värdagenten.
type Error struct {
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }

// MediaRequest ber värden hämta och packa upp ett installationsmedium,
// till exempel en Windows-ISO (se ADR 0008).
type MediaRequest struct {
	// Source är en https-länk eller en sökväg på värden.
	Source string `json:"source"`
	// SHA256 kontrolleras om den anges.
	SHA256 string `json:"sha256,omitempty"`
}

// Tillstånd för media.
const (
	MediaPreparing = "förbereds"
	MediaReady     = "klart"
	MediaFailed    = "misslyckades"
)

// MediaStatus är ett mediums tillstånd på värden.
type MediaStatus struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// Progress är 0–1 under hämtningen.
	Progress float64 `json:"progress,omitempty"`
	// ISO är sökvägen till ISO-filen och Dir den uppackade katalogen.
	ISO string `json:"iso,omitempty"`
	Dir string `json:"dir,omitempty"`
	// Language är Windows-mediets språk enligt sources/lang.ini, till exempel sv-SE.
	Language string `json:"language,omitempty"`
}
