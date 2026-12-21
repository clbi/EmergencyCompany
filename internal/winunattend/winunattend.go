// Package winunattend writes answer files (autounattend.xml) for Windows 11,
// so that the installation runs without questions (see ADR 0008). The answer file
// itself is shared with clbi/unattended-installer (ADR 0027).
package winunattend

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/clbi/emergencycompany/internal/unattended"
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

// Generate writes the answer file.
func Generate(o Options) ([]byte, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	v := unattended.Values{
		"generatedBy": "Created by EmergencyCompany.", "architecture": "amd64",
		"uiLanguage": o.UILanguage, "inputLocale": o.Locale, "systemLocale": o.Locale, "userLocale": o.Locale,
		"bypassHardwareChecks": false, "wipeDisk": true, "diskId": 0,
		"edition": o.Edition, "imageIndex": 0, "productKey": o.ProductKey,
		"organization": o.Organization, "computerName": o.ComputerName, "timeZone": o.TimeZone,
		"joinDomain": "", "joinUser": "", "joinPassword": "", "joinEntra": o.Join == Entra,
		"setupUrl": o.SetupURL, "setupSha256": strings.ToUpper(o.SetupSHA256), "setupArguments": o.SetupArgs,
		"administratorPassword": encodePassword(o.AdminPassword, "AdministratorPassword"),
		// The client agent creates the local account and installs the programs
		// and updates, so nobody has to sign in.
		"localAccount": "", "accountPassword": "", "autoLogon": false, "firstLogon": []unattended.Values(nil),
	}
	if o.Evaluation {
		v["edition"], v["imageIndex"], v["productKey"] = "", evaluationImage, ""
	}
	if o.Join == SambaAD {
		v["joinDomain"], v["joinUser"], v["joinPassword"] = o.Domain, o.JoinUser, o.JoinPassword
	}
	return unattended.AnswerFile(v)
}

// evaluationImage is the only image on the Evaluation Center's ISO.
const evaluationImage = 1

// encodePassword writes a password the way Windows SIM does: base64 of UTF-16
// with the element's name after it. It is not encryption.
func encodePassword(pw, element string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(pw + element)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// USBConfig is the same installation as a config for clbi/unattended-installer,
// which makes a USB stick from it and a Windows ISO. Windows chooses the
// computer names. If wipe is set, the stick erases the first disk of every
// computer that boots from it without asking.
func USBConfig(o Options, wipe bool) ([]byte, error) {
	o.ComputerName = "PC" // chosen by Windows, but the rest is checked
	if err := o.defaults(); err != nil {
		return nil, err
	}
	type obj = map[string]any
	c := obj{
		"computerName": "*", "architecture": "amd64", "organization": o.Organization,
		"edition": o.Edition, "productKey": o.ProductKey,
		"locale":   obj{"uiLanguage": o.UILanguage, "inputLocale": o.Locale, "systemLocale": o.Locale, "userLocale": o.Locale},
		"timeZone": o.TimeZone,
		"account":  obj{"builtInAdministrator": true, "password": o.AdminPassword, "autoLogon": false},
		"join":     obj{"type": "entra"},
		"disk":     obj{"wipe": wipe, "id": 0},
		"updates":  obj{"windowsUpdate": false},
		"apps":     []string{},
	}
	if o.SetupURL != "" {
		c["setupScript"] = obj{"url": o.SetupURL, "sha256": o.SetupSHA256, "arguments": o.SetupArgs}
	}
	if o.Evaluation {
		c["edition"], c["productKey"], c["imageIndex"] = "", "", evaluationImage
	}
	if o.Join == SambaAD {
		c["join"] = obj{"type": "domain", "domain": o.Domain, "user": o.JoinUser, "password": o.JoinPassword}
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return append(b, '\n'), err
}
