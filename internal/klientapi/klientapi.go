// Package klientapi är protokollet mellan klienthanteringen (ec-svc klient)
// och klientagenten (ec-klient) på företagets datorer: Windows (ADR 0008),
// Mac och Linux (ADR 0015).
package klientapi

import "time"

// EnrollRequest skickas en gång, med installationstoken från setup.ps1.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	// CSR är agentens nyckel (PEM), som klientcertifikatet utfärdas för.
	CSR string `json:"csr"`
}

// EnrollResponse ger agentens klientcertifikat.
type EnrollResponse struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
	// CA är klienthanteringens egen CA för agentcertifikat.
	CA string `json:"ca"`
}

// Report är det agenten berättar vid varje incheckning.
type Report struct {
	Hostname     string `json:"hostname"`
	AgentVersion string `json:"agentVersion"`
	// Platform är GOOS: windows, darwin eller linux. Tom betyder windows
	// (agenter från innan Mac och Linux fanns).
	Platform string `json:"platform,omitempty"`
	// Arch är GOARCH, till exempel amd64 eller arm64.
	Arch string `json:"arch,omitempty"`
	// PackageFormat är deb eller rpm på Linux: vilka paket datorn kan
	// installera. Tom betyder deb.
	PackageFormat string    `json:"packageFormat,omitempty"`
	OS            string    `json:"os"`        // till exempel Windows 11 Pro
	OSVersion     string    `json:"osVersion"` // till exempel 24H2 (26100.2605)
	Domain        string    `json:"domain,omitempty"`
	Addresses     []string  `json:"addresses,omitempty"`
	Booted        time.Time `json:"booted,omitempty"`
	// Packages är resultatet för varje paket.
	Packages []PackageResult `json:"packages,omitempty"`
	// PackageUpgrade säger att agenten kan uppdatera paket (Package.Upgrade)
	// och installera .dmg på Mac. Äldre agenter får inte sådana paket.
	PackageUpgrade bool `json:"packageUpgrade,omitempty"`
	// Socd säger om socd-agenten är installerad.
	Socd bool `json:"socd"`
	// CCCP är senaste CCCP-granskningen, om datorn granskar sig själv.
	CCCP *CCCPStatus `json:"cccp,omitempty"`
	// Errors är fel sedan förra incheckningen.
	Errors []string `json:"errors,omitempty"`
	// Hardening är resultatet av senaste härdningen (ADR 0016).
	Hardening *HardeningResult `json:"hardening,omitempty"`
	// LocalAdmin är det lokala administratörskontot vars lösenord finns hos
	// klienthanteringen, och BitLocker hur systemdisken är krypterad
	// (ADR 0016). Bara Windows.
	LocalAdmin string `json:"localAdmin,omitempty"`
	BitLocker  string `json:"bitlocker,omitempty"`
	// VPN är datorns VPN-tunnel (ADR 0018).
	VPN *VPNStatus `json:"vpn,omitempty"`
	// RebootRequired betyder att installerade uppdateringar väntar på att
	// datorn startas om (ADR 0021).
	RebootRequired bool `json:"rebootRequired,omitempty"`
}

// Lägen för datorns VPN-tunnel.
const (
	// VPNUp betyder att tunneln är uppe: datorn är utanför kontoret.
	VPNUp = "uppe"
	// VPNOffice betyder att datorn är på kontorets nät (kabel eller Wi-Fi)
	// och inte behöver tunneln.
	VPNOffice = "kontoret"
	// VPNOff betyder att datorn inte har fått någon VPN-inställning.
	VPNOff = "av"
	// VPNError betyder att tunneln borde vara uppe men inte kom upp.
	VPNError = "fel"
)

// VPNStatus är datorns VPN-tunnel (ADR 0018).
type VPNStatus struct {
	// PublicKey är tunnelns publika nyckel. Den privata nyckeln skapas på
	// datorn och lämnar den aldrig.
	PublicKey string `json:"publicKey"`
	// State är VPNUp, VPNOffice, VPNOff eller VPNError.
	State   string    `json:"state"`
	Address string    `json:"address,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// PackageResult är ett pakets tillstånd på datorn.
type PackageResult struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Error     string `json:"error,omitempty"`
}

// Instructions är svaret på en incheckning: hur datorn ska vara inställd.
type Instructions struct {
	// CheckinSeconds är tid till nästa incheckning.
	CheckinSeconds int `json:"checkinSeconds"`
	// Registry är policyer som registervärden under HKLM, inklusive
	// inställningarna för Windows Update.
	Registry []RegistryValue `json:"registry,omitempty"`
	Packages []Package       `json:"packages,omitempty"`
	// Socd talar om var socd-agenten ska skicka loggarna, om socd finns.
	Socd *Socd `json:"socd,omitempty"`
	// Hardening är härdningsskriptet för datorns plattform (ADR 0016).
	Hardening *Hardening `json:"hardening,omitempty"`
	// LocalAdmin är ett lokalt administratörskonto med unikt lösenord per
	// dator, som agenten lämnar till klienthanteringen innan det sätts. När
	// kontot finns stängs den inbyggda administratören av (ADR 0016).
	LocalAdmin *LocalAdmin `json:"localAdmin,omitempty"`
	// BitLocker krypterar systemdisken med TPM, efter att
	// återställningsnyckeln lämnats till klienthanteringen (ADR 0016).
	BitLocker bool `json:"bitlocker,omitempty"`
	// CCCP talar om var datorn ska skicka sina granskningsrapporter, om
	// CCCP-servern finns (ADR 0017).
	CCCP *CCCP `json:"cccp,omitempty"`
	// VPN är datorns VPN-tunnel, som är uppe hela tiden utom på kontorets
	// nät (ADR 0018). Saknas den tas tunneln bort.
	VPN *VPN `json:"vpn,omitempty"`
	// Agent är klientagenten för datorns plattform. Har datorn en annan
	// version byter agenten ut sig själv (ADR 0021).
	Agent *AgentUpdate `json:"agent,omitempty"`

	// Fälten nedan gäller Mac och Linux (ADR 0015). Windows får sina
	// motsvarigheter via setup.ps1, registret och Samba AD.

	// CA är företagets CA (PEM), som datorn och webbläsarna ska lita på.
	CA string `json:"ca,omitempty"`
	// Updates är hur systemuppdateringar installeras.
	Updates *UpdatePolicy `json:"updates,omitempty"`
	// Wifi är företagets Wi-Fi med inloggning via RADIUS.
	Wifi *Wifi `json:"wifi,omitempty"`
	// Shares är utdelningarna på filservern som användarna får som bokmärken.
	Shares []Share `json:"shares,omitempty"`
	// Links är företagets tjänster, som bokmärken i webbläsarna.
	Links []Link `json:"links,omitempty"`
	// Chat är företagets chatt, som chattprogrammet (Mattermost) ställs in
	// med. Windows får samma inställning som registervärden.
	Chat *Chat `json:"chat,omitempty"`
}

// Chat är företagets Mattermost-server, som chattprogrammet på datorerna
// ansluter till. Inloggningen sker på servern, med passkey via
// identitetstjänsten.
type Chat struct {
	Name string `json:"name"`
	URL  string `json:"url"` // till exempel https://chatt.exempel.se
}

// VPN är datorns WireGuard-tunnel till routern (ADR 0018).
type VPN struct {
	// Address är datorns adress i tunneln, till exempel 10.99.0.7.
	Address string `json:"address"`
	// ServerPublicKey och Endpoint (värd:port) är routerns.
	ServerPublicKey string `json:"serverPublicKey"`
	Endpoint        string `json:"endpoint"`
	// Routes är näten som går genom tunneln: tunnelns eget nät och LAN.
	Routes []string `json:"routes"`
	// DNS är företagets namnservrar, som används för Domain genom tunneln.
	DNS    []string `json:"dns,omitempty"`
	Domain string   `json:"domain,omitempty"`
	// Office är kontorets nät. Har datorn en adress där, och svarar Probe
	// med ett certifikat för ProbeName från företagets CA, är datorn på
	// kontoret och tunneln tas ner.
	Office    []string `json:"office,omitempty"`
	Probe     string   `json:"probe,omitempty"` // ip:port, till exempel 10.20.0.17:443
	ProbeName string   `json:"probeName,omitempty"`
}

// AgentUpdate är den klientagent som klienthanteringen delar ut.
type AgentUpdate struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// Hardening är ett skript som härdar datorn (ADR 0016). Agenten kör det
// som SYSTEM eller root när SHA256 ändras och en gång per dygn.
type Hardening struct {
	// Name är skriptets filnamn: windows.ps1, linux.sh eller macos.sh.
	Name   string `json:"name"`
	Script string `json:"script"`
	SHA256 string `json:"sha256"`
}

// HardeningResult är hur senaste körningen av härdningsskriptet gick.
type HardeningResult struct {
	SHA256  string    `json:"sha256"`
	Applied time.Time `json:"applied"`
	// Error är skriptets felutskrift om det misslyckades.
	Error string `json:"error,omitempty"`
}

// LocalAdmin är ett lokalt administratörskonto som klienthanteringen har
// lösenordet till.
type LocalAdmin struct {
	Name string `json:"name"`
	// RotateDays är hur ofta lösenordet byts.
	RotateDays int `json:"rotateDays"`
}

// Typer av hemligheter som datorerna lämnar till klienthanteringen.
const (
	EscrowAdmin     = "admin"
	EscrowBitLocker = "bitlocker"
)

// Escrow är en hemlighet som en dator lämnar till klienthanteringen:
// administratörskontots lösenord eller BitLockers återställningsnyckel.
type Escrow struct {
	Kind string `json:"kind"`
	// Name är kontot eller volymen, till exempel ec-admin eller C:.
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

// PlatformOf ger plattformen i en rapport; tom betyder Windows.
func PlatformOf(r Report) string {
	if r.Platform == "" {
		return Windows
	}
	return r.Platform
}

// Wifi är ett Wi-Fi-nät med WPA2/WPA3-Enterprise, EAP-TTLS och PAP mot
// företagets RADIUS. Användaren loggar in med sitt namn och lösenord ur
// katalogen.
type Wifi struct {
	SSID string `json:"ssid"`
	// ServerName är RADIUS-serverns namn i certifikatet, till exempel
	// radius.exempel.se. Datorn litar bara på det namnet från företagets CA.
	ServerName string `json:"serverName"`
}

// Share är en utdelning på filservern.
type Share struct {
	Name string `json:"name"` // till exempel Gemensam
	URL  string `json:"url"`  // smb://filer.exempel.se/gemensam
}

// Link är en av företagets webbtjänster.
type Link struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Environment är det dirigenten berättar om företagets nät för Mac- och
// Linux-datorerna: Wi-Fi, utdelningar och tjänster.
type Environment struct {
	Wifi   *Wifi   `json:"wifi,omitempty"`
	Shares []Share `json:"shares,omitempty"`
	Links  []Link  `json:"links,omitempty"`
}

// Typer av registervärden.
const (
	DWord  = "dword"
	String = "string"
)

// RegistryValue är ett värde under HKEY_LOCAL_MACHINE.
type RegistryValue struct {
	Key   string `json:"key"` // till exempel SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"` // decimalt för dword
}

// Package är ett program som ska finnas på datorn.
type Package struct {
	Name string `json:"name"`
	// Platform är windows (standard), darwin eller linux. På Mac installeras
	// .pkg med installer och .dmg genom att kopiera programmet till
	// /Applications, på Linux .deb med apt och .rpm med dnf.
	Platform string `json:"platform,omitempty"`
	// URL hämtas med agentens klientcertifikat, och kontrolleras mot SHA256.
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	// Args är argumenten. För .msi körs msiexec /i <fil> /qn /norestart <Args>.
	Args []string `json:"args,omitempty"`
	// DetectKey är en registernyckel under HKLM som finns när paketet är
	// installerat, till exempel SOFTWARE\Mozilla\Mozilla Firefox.
	DetectKey string `json:"detectKey,omitempty"`
	// DetectFile är en fil som finns när paketet är installerat.
	DetectFile string `json:"detectFile,omitempty"`
	// Upgrade installerar paketet igen när SHA256 ändras, även om det redan
	// finns: så hålls inbyggda program som chattprogrammet uppdaterade.
	// Agenten minns vilken fil den installerade senast.
	Upgrade bool `json:"upgrade,omitempty"`
}

// Socd är var datorns loggar ska skickas med socd-agenten.
type Socd struct {
	Server     string `json:"server"` // host:port, till exempel soc.exempel.se:6514
	ServerName string `json:"serverName,omitempty"`
	// AgentURL och AgentSHA256 är socd-agent för datorns plattform.
	AgentURL    string `json:"agentURL"`
	AgentSHA256 string `json:"agentSHA256"`
}

// CCCP är CCCP-servern och granskningsverktyget (ADR 0017).
type CCCP struct {
	// Server är CCCP-serverns adress, till exempel https://cccp.exempel.se.
	Server string `json:"server"`
	// Token är serverns registreringstoken, som datorn använder första
	// gången den skickar en rapport.
	Token string `json:"token"`
	// ToolURL och ToolSHA256 är granskningsverktyget (zip).
	ToolURL    string `json:"toolURL,omitempty"`
	ToolSHA256 string `json:"toolSHA256,omitempty"`
}

// CCCPStatus är datorns senaste CCCP-granskning.
type CCCPStatus struct {
	LastScan time.Time `json:"lastScan,omitzero"`
	// OK säger att rapporten kom fram till CCCP-servern.
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// SocdCertRequest ber om ett klientcertifikat för socd, från företagets CA.
type SocdCertRequest struct {
	CSR string `json:"csr"`
}

// SocdCertResponse är certifikatet och företagets CA.
type SocdCertResponse struct {
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

// Client är en dator som klienthanteringen känner till.
type Client struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	Enrolled time.Time `json:"enrolled"`
	LastSeen time.Time `json:"lastSeen,omitempty"`
	Report   *Report   `json:"report,omitempty"`
	// Revoked betyder att datorn inte längre får checka in.
	Revoked bool `json:"revoked,omitempty"`
	// VPN är datorns senaste VPN-inställning, med nyckeln den gäller för.
	VPN *ClientVPN `json:"vpn,omitempty"`
}

// ClientVPN är det klienthanteringen minns om en dators tunnel, så att den
// kan svara även när VPN-tjänsten inte nås.
type ClientVPN struct {
	PublicKey string    `json:"publicKey"`
	Settings  VPN       `json:"settings"`
	Updated   time.Time `json:"updated"`
}

// Policy är det administratören ställer in; klienthanteringen gör om den
// till Instructions.
type Policy struct {
	// Updates styr Windows Update, och systemuppdateringarna på Mac och Linux.
	Updates UpdatePolicy `json:"updates"`
	// Registry är egna registervärden.
	Registry []RegistryValue `json:"registry,omitempty"`
	// Packages är program som ska installeras. URL och SHA256 fylls i av
	// klienthanteringen för paket som laddats upp till den.
	Packages []Package `json:"packages,omitempty"`
	// CheckinMinutes är tid mellan incheckningar, standard 5.
	CheckinMinutes int `json:"checkinMinutes,omitempty"`
}

// UpdatePolicy är inställningar för Windows Update. Mac och Linux använder
// Automatic och Hour; uppskjutningen gäller bara Windows.
type UpdatePolicy struct {
	// Automatic installerar uppdateringar automatiskt enligt schemat.
	Automatic bool `json:"automatic"`
	// Hour är klockslaget (0–23) för installation, standard 3.
	Hour int `json:"hour"`
	// DeferFeatureDays och DeferQualityDays skjuter upp uppdateringar.
	DeferFeatureDays int `json:"deferFeatureDays,omitempty"`
	DeferQualityDays int `json:"deferQualityDays,omitempty"`
}
