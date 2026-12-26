// Package klientapi is the protocol between client management (ec-svc klient)
// and the client agent (ec-klient) on the company's computers: Windows (ADR 0008),
// Mac and Linux (ADR 0015).
package clientapi

import "time"

// EnrollRequest is sent once, with the installation token from setup.ps1.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	// CSR is the agent's key (PEM), which the client certificate is issued for.
	CSR string `json:"csr"`
}

// EnrollResponse gives the agent's client certificate.
type EnrollResponse struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
	// CA is client management's own CA for agent certificates.
	CA string `json:"ca"`
}

// Report is what the agent tells at every check-in.
type Report struct {
	Hostname     string `json:"hostname"`
	AgentVersion string `json:"agentVersion"`
	// Platform is GOOS: windows, darwin or linux. Empty means windows
	// (agents from before Mac and Linux existed).
	Platform string `json:"platform,omitempty"`
	// Arch is GOARCH, for example amd64 or arm64.
	Arch string `json:"arch,omitempty"`
	// PackageFormat is deb or rpm on Linux: which packages the computer can
	// install. Empty means deb.
	PackageFormat string    `json:"packageFormat,omitempty"`
	OS            string    `json:"os"`        // for example Windows 11 Pro
	OSVersion     string    `json:"osVersion"` // for example 24H2 (26100.2605)
	Domain        string    `json:"domain,omitempty"`
	Addresses     []string  `json:"addresses,omitempty"`
	Booted        time.Time `json:"booted,omitempty"`
	// Packages are the result for each package.
	Packages []PackageResult `json:"packages,omitempty"`
	// Apps are the result for each program installed with winget (ADR 0030).
	Apps []AppResult `json:"apps,omitempty"`
	// Removals are the result for each program in Instructions.Remove (ADR 0042).
	Removals []RemovalResult `json:"removals,omitempty"`
	// PackageUpgrade says that the agent can update packages (Package.Upgrade)
	// and install .dmg on Mac. Older agents do not get such packages.
	PackageUpgrade bool `json:"packageUpgrade,omitempty"`
	// Socd says whether the socd agent is installed.
	Socd bool `json:"socd"`
	// CCCP is the latest CCCP audit, if the computer audits itself.
	CCCP *CCCPStatus `json:"cccp,omitempty"`
	// Errors are errors since the previous check-in.
	Errors []string `json:"errors,omitempty"`
	// Hardening is the result of the latest hardening (ADR 0016).
	Hardening *HardeningResult `json:"hardening,omitempty"`
	// LocalAdmin is the local administrator account whose password is with
	// client management, and BitLocker how the system disk is encrypted
	// (ADR 0016). Windows only.
	LocalAdmin string `json:"localAdmin,omitempty"`
	BitLocker  string `json:"bitlocker,omitempty"`
	// VPN is the computer's VPN tunnel (ADR 0018).
	VPN *VPNStatus `json:"vpn,omitempty"`
	// RebootRequired means that installed updates are waiting for
	// the computer to restart (ADR 0021).
	RebootRequired bool `json:"rebootRequired,omitempty"`
}

// States of the computer's VPN tunnel (wire values, kept from older versions).
const (
	// VPNUp means that the tunnel is up: the computer is outside the office.
	VPNUp = "uppe"
	// VPNOffice means that the computer is on the office network (cable or Wi-Fi)
	// and does not need the tunnel.
	VPNOffice = "kontoret"
	// VPNOff means that the computer has not got any VPN setting.
	VPNOff = "av"
	// VPNError means that the tunnel should be up but did not come up.
	VPNError = "fel"
)

// VPNStatus is the computer's VPN tunnel (ADR 0018).
type VPNStatus struct {
	// PublicKey is the tunnel's public key. The private key is created on
	// the computer and never leaves it.
	PublicKey string `json:"publicKey"`
	// State is VPNUp, VPNOffice, VPNOff or VPNError.
	State   string    `json:"state"`
	Address string    `json:"address,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// PackageResult is a package's state on the computer.
type PackageResult struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Error     string `json:"error,omitempty"`
}

// RemovalResult is how it went with a program that should not be on the computer.
type RemovalResult struct {
	Name string `json:"name"`
	// Gone says that the program is not on the computer, whether or not it
	// ever was.
	Gone  bool   `json:"gone"`
	Error string `json:"error,omitempty"`
}

// AppResult is how it went with a program that is installed with winget.
type AppResult struct {
	ID        string `json:"id"`
	Installed bool   `json:"installed"`
	Error     string `json:"error,omitempty"`
}

// Apps are the programs a Windows computer should have, installed for all
// users with winget by the script from unattended-installer (ADR 0030).
type Apps struct {
	// IDs are winget ids, for example Mozilla.Firefox.
	IDs    []string `json:"ids"`
	Script string   `json:"script"`
	SHA256 string   `json:"sha256"`
	// Upgrade keeps the programs up to date, once a day at UpgradeHour.
	Upgrade     bool `json:"upgrade,omitempty"`
	UpgradeHour int  `json:"upgradeHour,omitempty"`
}

// Instructions is the answer to a check-in: how the computer should be configured.
type Instructions struct {
	// CheckinSeconds is the time to the next check-in.
	CheckinSeconds int `json:"checkinSeconds"`
	// Registry are policies as registry values under HKLM, including
	// the settings for Windows Update.
	Registry []RegistryValue `json:"registry,omitempty"`
	Packages []Package       `json:"packages,omitempty"`
	// Remove are programs that should not be on the computer (ADR 0042). They
	// are removed before Packages are installed. A program must not be in both.
	Remove []Removal `json:"remove,omitempty"`
	// Shortcuts are web services that get an icon of their own: on the desktop
	// and in the Start menu on Windows, in Applications on Mac. Linux has them
	// as bookmarks in the browsers (Links).
	Shortcuts []Link `json:"shortcuts,omitempty"`
	// Apps are programs that winget installs. Windows only.
	Apps *Apps `json:"apps,omitempty"`
	// Socd tells where the socd agent should send the logs, if socd exists.
	Socd *Socd `json:"socd,omitempty"`
	// Hardening is the hardening script for the computer's platform (ADR 0016).
	Hardening *Hardening `json:"hardening,omitempty"`
	// LocalAdmin is a local administrator account with a unique password per
	// computer, which the agent hands to client management before it is set. When
	// the account exists the built-in administrator is disabled (ADR 0016).
	LocalAdmin *LocalAdmin `json:"localAdmin,omitempty"`
	// BitLocker encrypts the system disk with the TPM, after the
	// recovery key has been handed to client management (ADR 0016).
	BitLocker bool `json:"bitlocker,omitempty"`
	// CCCP tells where the computer should send its audit reports, if
	// the CCCP server exists (ADR 0017).
	CCCP *CCCP `json:"cccp,omitempty"`
	// VPN is the computer's VPN tunnel, which is up all the time except on the office
	// network (ADR 0018). If it is missing, the tunnel is removed.
	VPN *VPN `json:"vpn,omitempty"`
	// Agent is the client agent for the computer's platform. If the computer has another
	// version, the agent replaces itself (ADR 0021).
	Agent *AgentUpdate `json:"agent,omitempty"`

	// The fields below apply to Mac and Linux (ADR 0015). Windows gets its
	// equivalents via setup.ps1, the registry and Samba AD.

	// CA is the company CA (PEM), which the computer and the browsers should trust.
	CA string `json:"ca,omitempty"`
	// Updates is how system updates are installed.
	Updates *UpdatePolicy `json:"updates,omitempty"`
	// Wifi is the company Wi-Fi with sign-in via RADIUS.
	Wifi *Wifi `json:"wifi,omitempty"`
	// Shares are the shares on the file server that the users get as bookmarks.
	Shares []Share `json:"shares,omitempty"`
	// Links are the company's services, as bookmarks in the browsers.
	Links []Link `json:"links,omitempty"`
	// Chat is the company chat, which the chat program (Mattermost) is set up
	// with. Windows gets the same setting as registry values.
	Chat *Chat `json:"chat,omitempty"`
}

// Chat is the company's Mattermost server, which the chat program on the computers
// connects to. Sign-in happens on the server, with a passkey via
// the identity service.
type Chat struct {
	Name string `json:"name"`
	URL  string `json:"url"` // for example https://chatt.exempel.se
}

// VPN is the computer's WireGuard tunnel to the router (ADR 0018).
type VPN struct {
	// Address is the computer's address in the tunnel, for example 10.99.0.7.
	Address string `json:"address"`
	// ServerPublicKey and Endpoint (host:port) are the router's.
	ServerPublicKey string `json:"serverPublicKey"`
	Endpoint        string `json:"endpoint"`
	// Routes are the networks that go through the tunnel: the tunnel's own network and the LAN.
	Routes []string `json:"routes"`
	// DNS are the company's name servers, which are used for Domain through the tunnel.
	DNS    []string `json:"dns,omitempty"`
	Domain string   `json:"domain,omitempty"`
	// Office is the office network. If the computer has an address there, and Probe answers
	// with a certificate for ProbeName from the company CA, the computer is at
	// the office and the tunnel is taken down.
	Office    []string `json:"office,omitempty"`
	Probe     string   `json:"probe,omitempty"` // ip:port, for example 10.20.0.17:443
	ProbeName string   `json:"probeName,omitempty"`
}

// AgentUpdate is the client agent that client management hands out.
type AgentUpdate struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// Hardening is a script that hardens the computer (ADR 0016). The agent runs it
// as SYSTEM or root when SHA256 changes and once a day.
type Hardening struct {
	// Name is the script's file name: windows.ps1, linux.sh or macos.sh.
	Name   string `json:"name"`
	Script string `json:"script"`
	SHA256 string `json:"sha256"`
}

// HardeningResult is how the latest run of the hardening script went.
type HardeningResult struct {
	SHA256  string    `json:"sha256"`
	Applied time.Time `json:"applied"`
	// Error is the script's error output if it failed.
	Error string `json:"error,omitempty"`
}

// LocalAdmin is a local administrator account that client management has
// the password to.
type LocalAdmin struct {
	Name string `json:"name"`
	// RotateDays is how often the password is changed.
	RotateDays int `json:"rotateDays"`
}

// Kinds of secrets that the computers hand to client management.
const (
	EscrowAdmin     = "admin"
	EscrowBitLocker = "bitlocker"
)

// Escrow is a secret that a computer hands to client management:
// the administrator account's password or BitLocker's recovery key.
type Escrow struct {
	Kind string `json:"kind"`
	// Name is the account or the volume, for example ec-admin or C:.
	Name    string    `json:"name"`
	Secret  string    `json:"secret"`
	Updated time.Time `json:"updated,omitempty"`
}

// Plattformar.
const (
	Windows = "windows"
	Darwin  = "darwin"
	Linux   = "linux"
)

// PlatformOf gives the platform in a report; empty means Windows.
func PlatformOf(r Report) string {
	if r.Platform == "" {
		return Windows
	}
	return r.Platform
}

// Wifi is a Wi-Fi network with WPA2/WPA3-Enterprise, EAP-TTLS and PAP against
// the company's RADIUS. The user signs in with their name and password from
// the directory.
type Wifi struct {
	SSID string `json:"ssid"`
	// ServerName is the RADIUS server's name in the certificate, for example
	// radius.exempel.se. The computer only trusts that name from the company CA.
	ServerName string `json:"serverName"`
}

// Share is a share on the file server.
type Share struct {
	Name string `json:"name"` // for example Gemensam
	URL  string `json:"url"`  // smb://filer.exempel.se/gemensam
}

// Link is one of the company's web services.
type Link struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Environment is what the conductor tells about the company network to the Mac and
// Linux computers: Wi-Fi, shares and services.
type Environment struct {
	Wifi   *Wifi   `json:"wifi,omitempty"`
	Shares []Share `json:"shares,omitempty"`
	Links  []Link  `json:"links,omitempty"`
}

// Types of registry values.
const (
	DWord  = "dword"
	String = "string"
)

// RegistryValue is a value under HKEY_LOCAL_MACHINE.
type RegistryValue struct {
	Key   string `json:"key"` // for example SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"` // decimal for dword
}

// Package is a program that should exist on the computer.
type Package struct {
	Name string `json:"name"`
	// Platform is windows (default), darwin or linux. On Mac
	// .pkg is installed with installer and .dmg by copying the program to
	// /Applications, on Linux .deb with apt and .rpm with dnf.
	Platform string `json:"platform,omitempty"`
	// URL is fetched with the agent's client certificate, and checked against SHA256.
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	// Args are the arguments. For .msi, msiexec /i <file> /qn /norestart <Args> runs.
	Args []string `json:"args,omitempty"`
	// DetectKey is a registry key under HKLM that exists when the package is
	// installed, for example SOFTWARE\Mozilla\Mozilla Firefox.
	DetectKey string `json:"detectKey,omitempty"`
	// DetectFile is a file that exists when the package is installed.
	DetectFile string `json:"detectFile,omitempty"`
	// Upgrade installs the package again when SHA256 changes, even if it already
	// exists: that is how built-in programs like the chat program are kept updated.
	// The agent remembers which file it installed last.
	Upgrade bool `json:"upgrade,omitempty"`
}

// Removal is a program that should not be on the computer. The agent uses the
// field for its own system and matches the whole name, never a part of it. Only
// what is installed for all users is removed, and the users' own files are kept.
type Removal struct {
	// Name is what the program is called in reports and logs.
	Name string `json:"name"`
	// MSI is the program's name under Installed apps in Windows. Only programs
	// that Windows Installer (.msi) installed are removed.
	MSI string `json:"msi,omitempty"`
	// MacApp is the program in /Applications, for example Firefox.app.
	MacApp string `json:"macApp,omitempty"`
	// LinuxPackage is the name of the deb or rpm package.
	LinuxPackage string `json:"linuxPackage,omitempty"`
}

// Socd is where the computer's logs should be sent with the socd agent.
type Socd struct {
	Server     string `json:"server"` // host:port, for example soc.exempel.se:6514
	ServerName string `json:"serverName,omitempty"`
	// AgentURL and AgentSHA256 are socd-agent for the computer's platform.
	AgentURL    string `json:"agentURL"`
	AgentSHA256 string `json:"agentSHA256"`
}

// CCCP is the CCCP server and the audit tool (ADR 0017).
type CCCP struct {
	// Server is the CCCP server's address, for example https://cccp.exempel.se.
	Server string `json:"server"`
	// Token is the server's registration token, which the computer uses the first
	// time it sends a report.
	Token string `json:"token"`
	// ToolURL and ToolSHA256 are the audit tool (zip).
	ToolURL    string `json:"toolURL,omitempty"`
	ToolSHA256 string `json:"toolSHA256,omitempty"`
}

// CCCPStatus is the computer's latest CCCP audit.
type CCCPStatus struct {
	LastScan time.Time `json:"lastScan,omitzero"`
	// OK says that the report reached the CCCP server.
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// SocdCertRequest asks for a client certificate for socd, from the company CA.
type SocdCertRequest struct {
	CSR string `json:"csr"`
}

// SocdCertResponse is the certificate and the company CA.
type SocdCertResponse struct {
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

// Client is a computer that client management knows about.
type Client struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	Enrolled time.Time `json:"enrolled"`
	LastSeen time.Time `json:"lastSeen,omitempty"`
	Report   *Report   `json:"report,omitempty"`
	// Revoked means that the computer may no longer check in.
	Revoked bool `json:"revoked,omitempty"`
	// VPN is the computer's latest VPN setting, with the key it applies to.
	VPN *ClientVPN `json:"vpn,omitempty"`
}

// ClientVPN is what client management remembers about a computer's tunnel, so that it
// can answer even when the VPN service is not reachable.
type ClientVPN struct {
	PublicKey string    `json:"publicKey"`
	Settings  VPN       `json:"settings"`
	Updated   time.Time `json:"updated"`
}

// Policy is what the administrator sets; client management turns it
// into Instructions.
type Policy struct {
	// Updates controls Windows Update, and the system updates on Mac and Linux.
	Updates UpdatePolicy `json:"updates"`
	// Registry are custom registry values.
	Registry []RegistryValue `json:"registry,omitempty"`
	// Packages are programs to install. URL and SHA256 are filled in by
	// client management for packages that have been uploaded to it.
	Packages []Package `json:"packages,omitempty"`
	// Apps are winget ids of programs for the Windows computers (ADR 0030).
	Apps []string `json:"apps,omitempty"`
	// CheckinMinutes is the time between check-ins, default 5.
	CheckinMinutes int `json:"checkinMinutes,omitempty"`
}

// UpdatePolicy is settings for Windows Update. Mac and Linux use
// Automatic and Hour; the deferral only applies to Windows.
type UpdatePolicy struct {
	// Automatic installerar uppdateringar automatiskt enligt schemat.
	Automatic bool `json:"automatic"`
	// Hour is the hour (0–23) for installation, default 3.
	Hour int `json:"hour"`
	// DeferFeatureDays and DeferQualityDays defer updates.
	DeferFeatureDays int `json:"deferFeatureDays,omitempty"`
	DeferQualityDays int `json:"deferQualityDays,omitempty"`
}
