// Package winunattend skriver svarsfiler (autounattend.xml) för Windows 11,
// så att installationen går utan frågor (se ADR 0008).
package winunattend

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"text/template"
)

// GenericProKey är Microsofts generiska installationsnyckel för Windows 11
// Pro. Den installerar men aktiverar inte.
const GenericProKey = "VK7JG-NPHTM-C97JM-9MPGT-3V66T"

// Join är hur datorn ansluts.
type Join string

// Sätt att ansluta datorn.
const (
	// SambaAD ansluter datorn till Samba AD i specialize-steget.
	SambaAD Join = "samba-ad"
	// Entra låter användaren logga in med sitt jobbkonto i OOBE, vilket
	// ansluter datorn till Entra ID.
	Entra Join = "entra"
)

// Options är det som skiljer installationerna åt.
type Options struct {
	ComputerName string // högst 15 tecken
	Organization string
	// UILanguage är installationsmediets språk, till exempel sv-SE.
	UILanguage string
	// Locale är språk för tangentbord, format och region, standard sv-SE.
	Locale   string
	TimeZone string // standard W. Europe Standard Time
	// Edition är namnet på avbilden i install.wim, standard Windows 11 Pro.
	Edition    string
	ProductKey string // standard GenericProKey
	// Evaluation installerar Windows 11 Enterprise Evaluation, den enda
	// avbilden på Evaluation Centers ISO. Den tar ingen produktnyckel, så
	// Edition och ProductKey används inte.
	Evaluation bool
	// AdminPassword blir lösenord för den inbyggda administratören.
	AdminPassword string

	Join Join
	// Domain, JoinUser och JoinPassword används för SambaAD.
	Domain       string
	JoinUser     string
	JoinPassword string

	// SetupURL är skriptet som körs i specialize-steget, efter att
	// SHA-256 kontrollerats mot SetupSHA256. Det får SetupArgs.
	SetupURL    string
	SetupSHA256 string
	SetupArgs   string
}

var (
	computerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,15}$`)
	sha256Hex    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	locale       = regexp.MustCompile(`^[a-z]{2,3}-[A-Z]{2}$`)
	safeArgs     = regexp.MustCompile(`^[A-Za-z0-9 ._:/=-]*$`)
)

func (o *Options) defaults() error {
	if o.Locale == "" {
		o.Locale = "sv-SE"
	}
	if o.UILanguage == "" {
		o.UILanguage = o.Locale
	}
	if o.TimeZone == "" {
		o.TimeZone = "W. Europe Standard Time"
	}
	if o.Edition == "" {
		o.Edition = "Windows 11 Pro"
	}
	if o.ProductKey == "" {
		o.ProductKey = GenericProKey
	}
	switch {
	case !computerName.MatchString(o.ComputerName):
		return fmt.Errorf("invalid computer name %q (at most 15 characters, A–Z, 0–9 and hyphens)", o.ComputerName)
	case !locale.MatchString(o.Locale) || !locale.MatchString(o.UILanguage):
		return errors.New("invalid language")
	case o.AdminPassword == "":
		return errors.New("the administrator password is missing")
	case o.Join != SambaAD && o.Join != Entra:
		return fmt.Errorf("unknown way to join %q", o.Join)
	case o.Join == SambaAD && (o.Domain == "" || o.JoinUser == "" || o.JoinPassword == ""):
		return errors.New("domain and join account are required for Samba AD")
	case o.SetupURL != "" && !sha256Hex.MatchString(o.SetupSHA256):
		return errors.New("SHA-256 for the install script is missing")
	case !safeArgs.MatchString(o.SetupArgs):
		return errors.New("invalid arguments to the install script")
	case strings.ContainsAny(o.SetupURL, "'\"` $;"):
		return errors.New("invalid address to the install script")
	}
	return nil
}

// SetupCommand är PowerShell-kommandot som hämtar installationsskriptet,
// kontrollerar det och kör det.
func (o *Options) SetupCommand() string {
	return fmt.Sprintf(`powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$f=Join-Path $env:WINDIR 'Temp\ec-setup.ps1'; `+
		`for($i=0;$i -lt 30;$i++){try{Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile $f; break}catch{Start-Sleep 10}}; `+
		`if((Get-FileHash -Algorithm SHA256 $f).Hash -ne '%s'){Write-Error 'fel kontrollsumma'; exit 1}; & $f %s"`,
		o.SetupURL, strings.ToUpper(o.SetupSHA256), o.SetupArgs)
}

// Generate skriver svarsfilen.
func Generate(o Options) ([]byte, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, &o); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

const component = `processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"`

var tmpl = template.Must(template.New("unattend").Funcs(template.FuncMap{"x": esc}).Parse(`<?xml version="1.0" encoding="utf-8"?>
<!-- Skapad av EmergencyCompany. -->
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" ` + component + `>
      <SetupUILanguage><UILanguage>{{x .UILanguage}}</UILanguage></SetupUILanguage>
      <InputLocale>{{x .Locale}}</InputLocale>
      <SystemLocale>{{x .Locale}}</SystemLocale>
      <UILanguage>{{x .UILanguage}}</UILanguage>
      <UserLocale>{{x .Locale}}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" ` + component + `>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>300</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
          <InstallFrom>
{{- if .Evaluation}}
            <MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>1</Value></MetaData>
{{- else}}
            <MetaData wcm:action="add"><Key>/IMAGE/NAME</Key><Value>{{x .Edition}}</Value></MetaData>
{{- end}}
          </InstallFrom>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>{{x .Organization}}</FullName>
        <Organization>{{x .Organization}}</Organization>
{{- if not .Evaluation}}
        <ProductKey><Key>{{x .ProductKey}}</Key><WillShowUI>OnError</WillShowUI></ProductKey>
{{- end}}
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" ` + component + `>
      <ComputerName>{{x .ComputerName}}</ComputerName>
      <RegisteredOrganization>{{x .Organization}}</RegisteredOrganization>
      <TimeZone>{{x .TimeZone}}</TimeZone>
    </component>
{{- if eq .Join "samba-ad"}}
    <component name="Microsoft-Windows-UnattendedJoin" ` + component + `>
      <Identification>
        <Credentials>
          <Domain>{{x .Domain}}</Domain>
          <Username>{{x .JoinUser}}</Username>
          <Password>{{x .JoinPassword}}</Password>
        </Credentials>
        <JoinDomain>{{x .Domain}}</JoinDomain>
      </Identification>
    </component>
{{- end}}
{{- if .SetupURL}}
    <component name="Microsoft-Windows-Deployment" ` + component + `>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>EmergencyCompany: CA och klientagent</Description>
          <Path>{{x .SetupCommand}}</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
{{- end}}
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" ` + component + `>
      <InputLocale>{{x .Locale}}</InputLocale>
      <SystemLocale>{{x .Locale}}</SystemLocale>
      <UILanguage>{{x .UILanguage}}</UILanguage>
      <UserLocale>{{x .Locale}}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" ` + component + `>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
{{- if eq .Join "samba-ad"}}
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
{{- end}}
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>{{x .AdminPassword}}</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
`))
