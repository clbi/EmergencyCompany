// Package winunattend writes answer files (autounattend.xml) for Windows 11,
// so that the installation runs without questions (see ADR 0008).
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

// GenericProKey is Microsoft's generic installation key for Windows 11
// Pro. It installs but does not activate.
const GenericProKey = "VK7JG-NPHTM-C97JM-9MPGT-3V66T"

// Join is how the computer is joined.
type Join string

// Ways to join the computer.
const (
	// SambaAD joins the computer to Samba AD in the specialize pass.
	SambaAD Join = "samba-ad"
	// Entra lets the user sign in with their work account in OOBE, which
	// joins the computer to Entra ID.
	Entra Join = "entra"
)

// Options is what differs between installations.
type Options struct {
	ComputerName string // at most 15 characters
	Organization string
	// UILanguage is the installation media's language, for example sv-SE.
	UILanguage string
	// Locale is the language for keyboard, formats and region, by default sv-SE.
	Locale   string
	TimeZone string // standard W. Europe Standard Time
	// Edition is the name of the image in install.wim, by default Windows 11 Pro.
	Edition    string
	ProductKey string // standard GenericProKey
	// Evaluation installs Windows 11 Enterprise Evaluation, the only
	// image on the Evaluation Center's ISO. It takes no product key, so
	// Edition and ProductKey are not used.
	Evaluation bool
	// AdminPassword becomes the password of the built-in administrator.
	AdminPassword string

	Join Join
	// Domain, JoinUser and JoinPassword are used for SambaAD.
	Domain       string
	JoinUser     string
	JoinPassword string

	// SetupURL is the script run in the specialize pass, after its
	// SHA-256 has been checked against SetupSHA256. It gets SetupArgs.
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

// SetupCommand is the PowerShell command that downloads the installation script,
// checks it and runs it.
func (o *Options) SetupCommand() string {
	return fmt.Sprintf(`powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$f=Join-Path $env:WINDIR 'Temp\ec-setup.ps1'; `+
		`for($i=0;$i -lt 30;$i++){try{Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile $f; break}catch{Start-Sleep 10}}; `+
		`if((Get-FileHash -Algorithm SHA256 $f).Hash -ne '%s'){Write-Error 'wrong checksum'; exit 1}; & $f %s"`,
		o.SetupURL, strings.ToUpper(o.SetupSHA256), o.SetupArgs)
}

// Generate writes the answer file.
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
<!-- Created by EmergencyCompany. -->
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
