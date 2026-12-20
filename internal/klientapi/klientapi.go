// Package klientapi är protokollet mellan klienthanteringen (ec-svc klient)
// och klientagenten (ec-klient) på Windows-datorerna (se ADR 0008).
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
	Hostname     string    `json:"hostname"`
	AgentVersion string    `json:"agentVersion"`
	OS           string    `json:"os"`        // till exempel Windows 11 Pro
	OSVersion    string    `json:"osVersion"` // till exempel 24H2 (26100.2605)
	Domain       string    `json:"domain,omitempty"`
	Addresses    []string  `json:"addresses,omitempty"`
	Booted       time.Time `json:"booted,omitempty"`
	// Packages är resultatet för varje paket.
	Packages []PackageResult `json:"packages,omitempty"`
	// Socd säger om socd-agenten är installerad.
	Socd bool `json:"socd"`
	// Errors är fel sedan förra incheckningen.
	Errors []string `json:"errors,omitempty"`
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
}

// Socd är var datorns loggar ska skickas med socd-agenten.
type Socd struct {
	Server     string `json:"server"` // host:port, till exempel soc.exempel.se:6514
	ServerName string `json:"serverName,omitempty"`
	// AgentURL och AgentSHA256 är socd-agent för Windows.
	AgentURL    string `json:"agentURL"`
	AgentSHA256 string `json:"agentSHA256"`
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
}

// Policy är det administratören ställer in; klienthanteringen gör om den
// till Instructions.
type Policy struct {
	// Updates styr Windows Update.
	Updates UpdatePolicy `json:"updates"`
	// Registry är egna registervärden.
	Registry []RegistryValue `json:"registry,omitempty"`
	// Packages är program som ska installeras. URL och SHA256 fylls i av
	// klienthanteringen för paket som laddats upp till den.
	Packages []Package `json:"packages,omitempty"`
	// CheckinMinutes är tid mellan incheckningar, standard 5.
	CheckinMinutes int `json:"checkinMinutes,omitempty"`
}

// UpdatePolicy är inställningar för Windows Update.
type UpdatePolicy struct {
	// Automatic installerar uppdateringar automatiskt enligt schemat.
	Automatic bool `json:"automatic"`
	// Hour är klockslaget (0–23) för installation, standard 3.
	Hour int `json:"hour"`
	// DeferFeatureDays och DeferQualityDays skjuter upp uppdateringar.
	DeferFeatureDays int `json:"deferFeatureDays,omitempty"`
	DeferQualityDays int `json:"deferQualityDays,omitempty"`
}
