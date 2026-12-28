// Package agentapi defines the API between conductor and host agent: HTTP with
// JSON over mutual TLS (see ADR 0002), and a client for the conductor.
package agentapi

import (
	"errors"
	"fmt"
	"time"

	"github.com/clbi/emergencycompany/internal/netconfig"
)

// Kind is the type of workload.
type Kind string

// Types of workload.
const (
	Container Kind = "container"
	VM        Kind = "vm"
)

// AppPrefix starts the workload names of the company's own apps (ADR 0026).
// No built-in service has a name that starts with it.
const AppPrefix = "app-"

// Port publishes a port from the workload on the host.
type Port struct {
	// HostIP restricts the port to one of the host's addresses; empty means all.
	HostIP    string `json:"hostIP,omitempty"`
	Host      int    `json:"host"`
	Container int    `json:"container"`
	Protocol  string `json:"protocol,omitempty"` // tcp (default) or udp
}

// Inbound are incoming ports to a workload on the host.
type Inbound struct {
	Ports []InboundPort `json:"ports"`
}

// ErrInvalidPort means a port outside 1–65535 or an unknown protocol.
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

// InboundPort is a port or a port range that is let in.
type InboundPort struct {
	Protocol string `json:"protocol"` // tcp or udp
	Port     int    `json:"port"`
	// To is the last port in a range; 0 means only Port.
	To int `json:"to,omitempty"`
}

// TCP and UDP give incoming ports.
func TCP(ports ...int) []InboundPort { return inbound("tcp", ports) }

// UDP gives incoming UDP ports.
func UDP(ports ...int) []InboundPort { return inbound("udp", ports) }

func inbound(proto string, ports []int) []InboundPort {
	out := make([]InboundPort, 0, len(ports))
	for _, p := range ports {
		out = append(out, InboundPort{Protocol: proto, Port: p})
	}
	return out
}

// Volume mounts a directory on the host in a container.
type Volume struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	// Propagation is the mount's propagation, for example "rslave" so that
	// a disk mounted on the host after start is visible in the container.
	Propagation string `json:"propagation,omitempty"`
}

// Workload describes a service that should run on the host. Sending the same
// Workload again is harmless (idempotent).
type Workload struct {
	Name  string `json:"name"`
	Kind  Kind   `json:"kind"`
	Image string `json:"image,omitempty"` // container image, or path to a qcow2 disk for a VM

	// Service runs one of the built-in services (ec-svc <Service>) from the host's
	// root directory for services, instead of a container image. It requires
	// neither a registry nor the internet (see ADR 0005). If Image is also given the
	// service runs in that image, with ec-svc mounted at /ec-svc, for services
	// that need other programs (for example Samba).
	Service string `json:"service,omitempty"`
	// Files are written by the host agent and mounted read-only at /etc/ec in
	// the container. The keys are file names without directories.
	Files map[string]string `json:"files,omitempty"`
	// Data gives the container a persistent directory at /data.
	Data bool `json:"data,omitempty"`
	// DataPath mounts the persistent directory at another path than /data, for
	// images that keep their data elsewhere (the company's own apps, ADR 0026).
	DataPath string `json:"dataPath,omitempty"`

	// Container
	Env          map[string]string `json:"env,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Ports        []Port            `json:"ports,omitempty"`
	Volumes      []Volume          `json:"volumes,omitempty"`
	HostNetwork  bool              `json:"hostNetwork,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	// IPForward turns on IPv4 forwarding on the host before the container starts
	// (for firewall and router). Requires HostNetwork.
	IPForward bool `json:"ipForward,omitempty"`
	// Network connects the container to its own podman network where the containers
	// reach each other by name (ec-<name>). The network is created when needed.
	Network string `json:"network,omitempty"`
	// Alias is one more name for the container on Network. Requires Network.
	Alias string `json:"alias,omitempty"`
	// RegistryAuth is the sign-in to the image's registry, for a private image.
	RegistryAuth *RegistryAuth `json:"registryAuth,omitempty"`
	// Owner is the UID that owns /etc/ec and /data, for images that do not run
	// as root (for example Postgres).
	Owner int `json:"owner,omitempty"`
	// Hosts are added to the container's /etc/hosts (name -> address), for names
	// in the company's domain that the host's own DNS does not know.
	Hosts map[string]string `json:"hosts,omitempty"`
	// Devices are devices from the host, for example /dev/net/tun.
	Devices []string `json:"devices,omitempty"`
	// Inbound are the ports the host's firewall should let in to a
	// workload with HostNetwork (ADR 0016). Nil means that the workload
	// has not said which ports it needs, and then the host's firewall stays
	// open so that nothing stops working.
	Inbound *Inbound `json:"inbound,omitempty"`

	// VM
	MemoryMB int    `json:"memoryMB,omitempty"`
	CPUs     int    `json:"cpus,omitempty"`
	Bridge   string `json:"bridge,omitempty"`
	// DiskGB creates a new empty disk when Image is empty.
	DiskGB int `json:"diskGB,omitempty"`
	// InstallISO installs the VM from an ISO on the host (for example
	// the Windows medium) instead of starting a ready-made disk.
	InstallISO string `json:"installISO,omitempty"`
	// InstallFiles are put on an extra CD, for example autounattend.xml.
	InstallFiles map[string]string `json:"installFiles,omitempty"`
	// Windows gives UEFI with Secure Boot, TPM 2.0 and devices that Windows has
	// drivers for (SATA and e1000e).
	Windows bool `json:"windows,omitempty"`
	// MAC is the network card's address, for example for a fixed DHCP address.
	MAC string `json:"mac,omitempty"`
}

// RegistryAuth is a sign-in to a container registry, for example ghcr.io with
// a GitHub user name and a token that may read packages.
type RegistryAuth struct {
	Registry string `json:"registry"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// State is a workload's state.
type State string

// States for workloads.
const (
	Running State = "running"
	Stopped State = "stopped"
	Missing State = "missing"
)

// WorkloadStatus is a workload's current state.
type WorkloadStatus struct {
	Name   string `json:"name"`
	Kind   Kind   `json:"kind"`
	Image  string `json:"image,omitempty"`
	State  State  `json:"state"`
	Detail string `json:"detail,omitempty"`
	// Restarts is how many times the container has been restarted after
	// exiting. If it increases, the service is crashing.
	Restarts int `json:"restarts,omitempty"`
}

// Logs are a workload's latest log lines (GET /v1/workloads/{name}/logs).
type Logs struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// HostInfo describes the host.
type HostInfo struct {
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	CPUs     int    `json:"cpus"`
	MemoryMB int    `json:"memoryMB"`
	// Usage is the load right now. Nil from an older host agent and during the
	// first seconds after the host agent starts.
	Usage *Usage `json:"usage,omitempty"`
	Kinds []Kind `json:"kinds"` // which types of workload the host can run
	// Interfaces are physical cards and bridges.
	Interfaces []Interface `json:"interfaces,omitempty"`
	// Nameservers are the host's DNS servers (for example from the internet provider).
	Nameservers []string `json:"nameservers,omitempty"`
	// Updates are the host's security updates (ADR 0021).
	Updates *UpdateStatus `json:"updates,omitempty"`
}

// Usage is how much of a host's CPU and memory is in use.
type Usage struct {
	// CPUPercent is the load over all CPUs in the last seconds, 0–100.
	CPUPercent float64 `json:"cpuPercent"`
	// MemoryUsedMB is the memory held by programs and VMs, without file cache.
	MemoryUsedMB int `json:"memoryUsedMB"`
}

// UpdateStatus is a machine's security updates (ADR 0021).
type UpdateStatus struct {
	// Apt is false on a machine installed from an image without apt;
	// it is only updated with a new USB stick.
	Apt bool `json:"apt"`
	// LastUpgrade is when unattended-upgrades last ran, and LastRefresh
	// when the package lists were last fetched.
	LastUpgrade time.Time `json:"lastUpgrade,omitzero"`
	LastRefresh time.Time `json:"lastRefresh,omitzero"`
	// Installed is when the machine was installed from the USB stick.
	Installed time.Time `json:"installed,omitzero"`
	// Upgrading means that the conductor's request for security updates is being
	// carried out, and UpgradeError why the latest one failed (ADR 0039).
	Upgrading    bool   `json:"upgrading,omitempty"`
	UpgradeError string `json:"upgradeError,omitempty"`
	// RebootRequired means that an updated package requires a restart, which
	// the conductor does in the maintenance window. RebootPackages are the packages.
	RebootRequired bool     `json:"rebootRequired,omitempty"`
	RebootPackages []string `json:"rebootPackages,omitempty"`
	// PendingWorkloads are workloads that have a newer image or ec-svc
	// than the one they started with, and that are restarted in the maintenance window.
	PendingWorkloads []string `json:"pendingWorkloads,omitempty"`
	// Kernel is the running kernel (uname -r). KernelInstalled is the latest
	// kernel installed from a release (issue #146), empty if the machine
	// still has the kernel from the USB stick.
	Kernel          string `json:"kernel,omitempty"`
	KernelInstalled string `json:"kernelInstalled,omitempty"`
}

// KernelFailed says whether the most recently installed kernel did not start:
// the machine has restarted since it was installed but runs another kernel,
// because systemd-boot fell back to the previous one.
func (s UpdateStatus) KernelFailed() bool {
	return s.KernelInstalled != "" && s.Kernel != "" && s.Kernel != s.KernelInstalled && !s.RebootRequired
}

// Interface is a network card on the host.
type Interface struct {
	Name         string   `json:"name"`
	MAC          string   `json:"mac,omitempty"`
	Addresses    []string `json:"addresses,omitempty"` // IPv4 with prefix
	Up           bool     `json:"up"`
	DefaultRoute bool     `json:"defaultRoute,omitempty"`
	// NoCable means that the card is on but has no link: no cable, or nothing
	// switched on at the other end. False from an older host agent.
	NoCable bool `json:"noCable,omitempty"`
}

// InternetTestRequest asks the host to test its way out to the internet
// through the card WAN (POST /v1/internet-test, ADR 0031).
type InternetTestRequest struct {
	WAN string `json:"wan"`
}

// CheckState is how a check in the internet test went.
type CheckState string

// States for the checks in the internet test.
const (
	CheckOK      CheckState = "ok"
	CheckWarning CheckState = "warning"
	CheckFailed  CheckState = "failed"
	CheckSkipped CheckState = "skipped"
)

// InternetCheck is one check in the internet test.
type InternetCheck struct {
	ID    string     `json:"id"`
	Title string     `json:"title"`
	State CheckState `json:"state"`
	// Detail is what was seen, and Help what to try, the most likely first.
	Detail string   `json:"detail,omitempty"`
	Help   []string `json:"help,omitempty"`
}

// InternetTest is the result of the internet test, in the order the checks
// depend on each other: the first one that failed is where to start.
type InternetTest struct {
	Checks []InternetCheck `json:"checks"`
}

// Logging tells where the host should send its logs (socd) and with which
// client certificate. All fields are PEM except the addresses.
type Logging struct {
	// Address is socd's syslog receiver, for example 10.20.0.15:6514.
	Address string `json:"address"`
	// ServerName is the name in socd's server certificate.
	ServerName string `json:"serverName"`
	CA         string `json:"ca"`
	Cert       string `json:"cert"`
	Key        string `json:"key"`
}

// CCCP is where the host should send its CCCP reports (PUT /v1/cccp, ADR 0017).
type CCCP struct {
	// Server is the CCCP server's address, for example https://cccp.exempel.se.
	Server string `json:"server"`
	// Token is the server's registration token.
	Token string `json:"token"`
	// CA is the company CA (PEM).
	CA string `json:"ca"`
	// Address is the server's IP address, which the host puts in /etc/hosts.
	Address string `json:"address,omitempty"`
}

// Error is an error response from the host agent.
type Error struct {
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }

// MediaRequest asks the host to download and unpack an installation medium,
// for example a Windows ISO (see ADR 0008).
type MediaRequest struct {
	// Source is an https link or a path on the host.
	Source string `json:"source"`
	// SHA256 is checked if it is given.
	SHA256 string `json:"sha256,omitempty"`
}

// States for media (wire values, kept from older versions).
const (
	MediaPreparing = "förbereds"
	MediaReady     = "klart"
	MediaFailed    = "misslyckades"
)

// MediaStatus is a medium's state on the host.
type MediaStatus struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// Progress is 0–1 during the download.
	Progress float64 `json:"progress,omitempty"`
	// ISO is the path to the ISO file, if it is kept, and Dir the unpacked directory.
	ISO string `json:"iso,omitempty"`
	Dir string `json:"dir,omitempty"`
	// Language is the Windows medium's language according to sources/lang.ini, for example sv-SE.
	Language string `json:"language,omitempty"`
}

// BackupMethod is how a workload's data is read so that the backup is consistent
// (see ADR 0014).
type BackupMethod string

// Ways to take a backup.
const (
	// BackupPause pauses the container (podman pause) while /data is read.
	BackupPause BackupMethod = "paus"
	// BackupLive reads /data while the container runs, for example the file server.
	BackupLive BackupMethod = "utan-paus"
	// BackupPgDump takes a pg_dump in the container instead of the database files.
	BackupPgDump BackupMethod = "pg_dump"
	// BackupSamba takes `samba-tool domain backup offline` in the container.
	BackupSamba BackupMethod = "samba"
)

// BackupRequest asks the host to back up its workloads with restic to
// the backup store.
type BackupRequest struct {
	// Repository is the restic repository, for example
	// rest:https://backup.exempel.se/foretag/.
	Repository string `json:"repository"`
	// Password is the repository's password (the recovery key).
	Password string `json:"password"`
	// CA is the company CA that the backup store's certificate is checked against, and
	// Cert and Key the host's client certificate for the backup store. All are PEM.
	CA   string `json:"ca,omitempty"`
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
	// PlanVersion is the conductor's plan version, which the backup is tagged with.
	PlanVersion string `json:"planVersion,omitempty"`
	// Workloads are the workloads to include. Empty means all containers
	// on the host that have /data, with the way that suits the workload.
	Workloads []BackupWorkload `json:"workloads,omitempty"`
}

// BackupWorkload is a workload to include in the backup. Without Method the
// way is chosen by the name (see vardbackup.MethodFor).
type BackupWorkload struct {
	Name   string       `json:"name"`
	Method BackupMethod `json:"method,omitempty"`
}

// States for backups (wire values, kept from older versions).
const (
	BackupRunning = "kör"
	BackupDone    = "klar"
	BackupFailed  = "misslyckades"
)

// BackupStatus is the state of the host's latest backup.
type BackupStatus struct {
	// State is empty if the host has not taken a backup since it started.
	State    string           `json:"state,omitempty"`
	Started  time.Time        `json:"started,omitzero"`
	Finished time.Time        `json:"finished,omitzero"`
	Results  []WorkloadBackup `json:"results,omitempty"`
}

// WorkloadBackup is the result for a workload.
type WorkloadBackup struct {
	Name   string       `json:"name"`
	Method BackupMethod `json:"method"`
	State  string       `json:"state"`
	Detail string       `json:"detail,omitempty"`
	// Snapshot is the restic snapshot's id.
	Snapshot string `json:"snapshot,omitempty"`
	// FilesChanged are new and changed files since the previous backup, and Bytes
	// how much was added to the repository.
	FilesChanged int64     `json:"filesChanged"`
	Bytes        int64     `json:"bytes"`
	Seconds      float64   `json:"seconds"`
	Finished     time.Time `json:"finished"`
}

// RestoreRequest asks the host to restore a workload's data from a
// snapshot (ADR 0014). The repository and the keys are given as for backup.
type RestoreRequest struct {
	BackupRequest
	// Workload is the workload and Snapshot the snapshot's id.
	Workload string `json:"workload"`
	Snapshot string `json:"snapshot"`
	// Path is a folder under the workload's /data, for example
	// utdelningar/ekonomi/Avtal. It is read back to a new folder
	// (restored-<date>) next to it, and nothing is overwritten. Empty means all of
	// /data: the workload is stopped, the current data is set aside and
	// replaced, and the workload is started again.
	Path string `json:"path,omitempty"`
}

// RestoreResult is the result of a restore.
type RestoreResult struct {
	// Target is where the data ended up, on the host.
	Target string `json:"target"`
	// Previous is where the earlier data was set aside, in a full
	// restore.
	Previous string `json:"previous,omitempty"`
}

// Guard says who may connect straight to the web services' own addresses on
// port 443 (PUT /v1/guard). Everyone else has to go through the web application
// firewall (ADR 0035). No addresses means no guard.
type Guard struct {
	Addresses []string `json:"addresses"`
	From      []string `json:"from"`
}

// FirewallTable is a table in the host's nftables, as nft prints it.
type FirewallTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	Rules  string `json:"rules"`
}

// Firewall is the firewall's actual state on the host (GET /v1/brandvagg), for
// the conductor's check of deviations (ADR 0022).
type Firewall struct {
	Tables []FirewallTable `json:"tables"`
}

// NetworkStatus is the host's network settings (GET /v1/network).
type NetworkStatus struct {
	Network netconfig.Network `json:"network"`
	// Cards are the host's physical network cards.
	Cards []netconfig.NIC `json:"cards"`
	// Pending is a change that is not confirmed yet.
	Pending *netconfig.Pending `json:"pending,omitempty"`
}

// NetworkRequest changes the host's network settings (PUT /v1/network).
type NetworkRequest struct {
	Network netconfig.Network `json:"network"`
	// KeepSeconds is how long the host waits for the confirmation before the
	// old settings come back.
	KeepSeconds int `json:"keepSeconds"`
}
