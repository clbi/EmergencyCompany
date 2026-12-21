// Package agentapi definierar API:t mellan dirigent och värdagent: HTTP med
// JSON över ömsesidig TLS (se ADR 0002), och en klient för dirigenten.
package agentapi

import (
	"errors"
	"fmt"
	"time"
)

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

// Inbound är inkommande portar till en arbetslast på värden.
type Inbound struct {
	Ports []InboundPort `json:"ports"`
}

// ErrInvalidPort betyder en port utanför 1–65535 eller okänt protokoll.
var ErrInvalidPort = errors.New("invalid port")

// Validate kontrollerar portarna.
func (in *Inbound) Validate() error {
	if in == nil {
		return nil
	}
	for _, p := range in.Ports {
		if (p.Protocol != "tcp" && p.Protocol != "udp") || p.Port < 1 || p.Port > 65535 || (p.To != 0 && (p.To < p.Port || p.To > 65535)) {
			return fmt.Errorf("%w: %s %d–%d", ErrInvalidPort, p.Protocol, p.Port, p.To)
		}
	}
	return nil
}

// InboundPort är en port eller ett portintervall som släpps in.
type InboundPort struct {
	Protocol string `json:"protocol"` // tcp eller udp
	Port     int    `json:"port"`
	// To är sista porten i ett intervall; 0 betyder bara Port.
	To int `json:"to,omitempty"`
}

// TCP och UDP ger inkommande portar.
func TCP(ports ...int) []InboundPort { return inbound("tcp", ports) }

// UDP ger inkommande UDP-portar.
func UDP(ports ...int) []InboundPort { return inbound("udp", ports) }

func inbound(proto string, ports []int) []InboundPort {
	out := make([]InboundPort, 0, len(ports))
	for _, p := range ports {
		out = append(out, InboundPort{Protocol: proto, Port: p})
	}
	return out
}

// Volume monterar en katalog på värden i en container.
type Volume struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	// Propagation är monteringens spridning, till exempel "rslave" så att
	// en disk som monteras på värden efter start syns i containern.
	Propagation string `json:"propagation,omitempty"`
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
	// Inbound är portarna som värdens brandvägg ska släppa in till en
	// arbetslast med HostNetwork (ADR 0016). Nil betyder att arbetslasten
	// inte har sagt vilka portar den behöver, och då står värdens brandvägg
	// öppen så att inget slutar fungera.
	Inbound *Inbound `json:"inbound,omitempty"`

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
	// Updates är värdens säkerhetsuppdateringar (ADR 0021).
	Updates *UpdateStatus `json:"updates,omitempty"`
}

// UpdateStatus är en maskins säkerhetsuppdateringar (ADR 0021).
type UpdateStatus struct {
	// Apt är falskt på en maskin som installerats från en image utan apt;
	// den uppdateras bara med ett nytt USB-minne.
	Apt bool `json:"apt"`
	// LastUpgrade är när unattended-upgrades senast kördes, och LastRefresh
	// när paketlistorna senast hämtades.
	LastUpgrade time.Time `json:"lastUpgrade,omitzero"`
	LastRefresh time.Time `json:"lastRefresh,omitzero"`
	// RebootRequired betyder att ett uppdaterat paket kräver omstart, som
	// dirigenten gör i underhållsfönstret. RebootPackages är paketen.
	RebootRequired bool     `json:"rebootRequired,omitempty"`
	RebootPackages []string `json:"rebootPackages,omitempty"`
	// PendingWorkloads är arbetslaster som har en nyare avbild eller ec-svc
	// än den de startade med, och som startas om i underhållsfönstret.
	PendingWorkloads []string `json:"pendingWorkloads,omitempty"`
	// Kernel är kärnan som körs (uname -r). KernelInstalled är den senaste
	// kärnan som installerats från en release (issue #146), tom om maskinen
	// har kvar kärnan från USB-minnet.
	Kernel          string `json:"kernel,omitempty"`
	KernelInstalled string `json:"kernelInstalled,omitempty"`
}

// KernelFailed säger om den senast installerade kärnan inte startade:
// maskinen har startat om sedan den installerades men kör en annan kärna,
// eftersom systemd-boot gick tillbaka till den förra.
func (s UpdateStatus) KernelFailed() bool {
	return s.KernelInstalled != "" && s.Kernel != "" && s.Kernel != s.KernelInstalled && !s.RebootRequired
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

// BackupMethod är hur en arbetslasts data läses så att backupen blir hel
// (se ADR 0014).
type BackupMethod string

// Sätt att ta backup.
const (
	// BackupPause pausar containern (podman pause) medan /data läses.
	BackupPause BackupMethod = "paus"
	// BackupLive läser /data medan containern kör, till exempel filservern.
	BackupLive BackupMethod = "utan-paus"
	// BackupPgDump tar en pg_dump i containern i stället för databasfilerna.
	BackupPgDump BackupMethod = "pg_dump"
	// BackupSamba tar `samba-tool domain backup offline` i containern.
	BackupSamba BackupMethod = "samba"
)

// BackupRequest ber värden ta backup av sina arbetslaster med restic till
// backuplagret.
type BackupRequest struct {
	// Repository är restic-förrådet, till exempel
	// rest:https://backup.exempel.se/foretag/.
	Repository string `json:"repository"`
	// Password är förrådets lösenord (återställningsnyckeln).
	Password string `json:"password"`
	// CA är företagets CA som backuplagrets certifikat kontrolleras mot, och
	// Cert och Key värdens klientcertifikat för backuplagret. Alla är PEM.
	CA   string `json:"ca,omitempty"`
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
	// PlanVersion är dirigentens planversion, som backupen märks med.
	PlanVersion string `json:"planVersion,omitempty"`
	// Workloads är arbetslasterna som ska med. Tom betyder alla containrar
	// på värden som har /data, med det sätt som passar arbetslasten.
	Workloads []BackupWorkload `json:"workloads,omitempty"`
}

// BackupWorkload är en arbetslast som ska med i backupen. Utan Method väljs
// sättet efter namnet (se vardbackup.MethodFor).
type BackupWorkload struct {
	Name   string       `json:"name"`
	Method BackupMethod `json:"method,omitempty"`
}

// Tillstånd för backuper.
const (
	BackupRunning = "kör"
	BackupDone    = "klar"
	BackupFailed  = "misslyckades"
)

// BackupStatus är tillståndet för värdens senaste backup.
type BackupStatus struct {
	// State är tom om värden inte tagit någon backup sedan den startade.
	State    string           `json:"state,omitempty"`
	Started  time.Time        `json:"started,omitzero"`
	Finished time.Time        `json:"finished,omitzero"`
	Results  []WorkloadBackup `json:"results,omitempty"`
}

// WorkloadBackup är resultatet för en arbetslast.
type WorkloadBackup struct {
	Name   string       `json:"name"`
	Method BackupMethod `json:"method"`
	State  string       `json:"state"`
	Detail string       `json:"detail,omitempty"`
	// Snapshot är restic-ögonblicksbildens id.
	Snapshot string `json:"snapshot,omitempty"`
	// FilesChanged är nya och ändrade filer sedan förra backupen, och Bytes
	// hur mycket som lades till i förrådet.
	FilesChanged int64     `json:"filesChanged"`
	Bytes        int64     `json:"bytes"`
	Seconds      float64   `json:"seconds"`
	Finished     time.Time `json:"finished"`
}

// RestoreRequest ber värden återställa en arbetslasts data från en
// ögonblicksbild (ADR 0014). Förrådet och nycklarna anges som för backup.
type RestoreRequest struct {
	BackupRequest
	// Workload är arbetslasten och Snapshot ögonblicksbildens id.
	Workload string `json:"workload"`
	Snapshot string `json:"snapshot"`
	// Path är en mapp under arbetslastens /data, till exempel
	// utdelningar/ekonomi/Avtal. Den läses tillbaka till en ny mapp
	// (återställt-<datum>) bredvid, och inget skrivs över. Tom betyder hela
	// /data: arbetslasten stoppas, den nuvarande datan sparas undan och
	// ersätts, och arbetslasten startas igen.
	Path string `json:"path,omitempty"`
}

// RestoreResult är resultatet av en återställning.
type RestoreResult struct {
	// Target är där datan hamnade, på värden.
	Target string `json:"target"`
	// Previous är där den tidigare datan sparades undan, vid hel
	// återställning.
	Previous string `json:"previous,omitempty"`
}

// FirewallTable är en tabell i värdens nftables, som nft skriver ut den.
type FirewallTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	Rules  string `json:"rules"`
}

// Firewall är brandväggens verkliga läge på värden (GET /v1/brandvagg), för
// dirigentens kontroll av avvikelser (ADR 0022).
type Firewall struct {
	Tables []FirewallTable `json:"tables"`
}
