// Package phoneprofile gives users' phones the company's settings without MDM
// (ADR 0025): the company CA, the Wi-Fi and a VPN device of their own. An iPhone
// gets one .mobileconfig, an Android phone a WireGuard file and the CA. The
// files are emailed with instructions, or handed over from the Users page.
package phoneprofile

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/template"
)

// Platform is the kind of phone.
type Platform string

const (
	IPhone  Platform = "iphone"
	Android Platform = "android"
)

// deviceName is what the phone is called on the VPN page.
func (p Platform) deviceName() string {
	if p == IPhone {
		return "iPhone"
	}
	return "Android phone"
}

// File is a file for the phone.
type File struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data []byte `json:"data"` // base64 in JSON
}

// profile is what a user's phone needs to know.
type profile struct {
	Company string
	Domain  string
	CA      []byte // PEM
	UID     string
	Name    string // the user's first name, for the greeting
	// SSID is the company's Wi-Fi, or empty. RadiusName is the name in the
	// RADIUS server's certificate.
	SSID       string
	RadiusName string
	// WireGuard is the VPN configuration in wg-quick format and Endpoint the
	// address the phone connects to.
	WireGuard string
	Endpoint  string
	VPNPage   string
	SignIn    string
}

// tunnelName is the VPN's name in the phone. The WireGuard app for Android
// takes it from the file name and allows at most 15 characters.
const tunnelName = "company-vpn"

func (p profile) files(pl Platform) ([]File, error) {
	if pl == IPhone {
		b, err := p.mobileConfig()
		if err != nil {
			return nil, err
		}
		return []File{{Name: "company-phone.mobileconfig", Type: "application/x-apple-aspen-config", Data: b}}, nil
	}
	return []File{
		{Name: tunnelName + ".conf", Type: "application/octet-stream", Data: []byte(p.WireGuard)},
		{Name: "company-ca.crt", Type: "application/x-x509-ca-cert", Data: p.CA},
	}, nil
}

// mobileConfig is the profile for iPhone. It is not signed, since the phone
// does not trust the company CA until the profile is installed.
func (p profile) mobileConfig() ([]byte, error) {
	block, _ := pem.Decode(p.CA)
	if block == nil {
		return nil, errors.New("the company CA is damaged")
	}
	labels := strings.Split(p.Domain, ".")
	slices.Reverse(labels)
	var buf bytes.Buffer
	err := mobileTmpl.Execute(&buf, map[string]any{
		"P": p, "CA": base64.StdEncoding.EncodeToString(block.Bytes), "Tunnel": tunnelName,
		// The same identifier every time, so that a new profile replaces the
		// user's old one on the phone.
		"Ident":  strings.Join(labels, ".") + ".phone." + p.UID,
		"CAUUID": newUUID(),
	})
	return buf.Bytes(), err
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // does not fail
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func escapeXML(s string) (string, error) {
	var b strings.Builder
	err := xml.EscapeText(&b, []byte(s))
	return b.String(), err
}

// The WireGuard payload follows MOBILECONFIG.md in wireguard-apple.
var mobileTmpl = template.Must(template.New("mobileconfig").Funcs(template.FuncMap{"x": escapeXML, "uuid": newUUID}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>{{x .P.Company}}</string>
	<key>PayloadOrganization</key>
	<string>{{x .P.Company}}</string>
	<key>PayloadDescription</key>
	<string>The company CA{{if .P.SSID}}, the Wi-Fi network {{x .P.SSID}}{{end}} and the VPN for {{x .P.UID}}.</string>
	<key>PayloadIdentifier</key>
	<string>{{x .Ident}}</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{{uuid}}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadDisplayName</key>
			<string>Company CA</string>
			<key>PayloadIdentifier</key>
			<string>{{x .Ident}}.ca</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{{.CAUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadContent</key>
			<data>{{.CA}}</data>
		</dict>
{{- if .P.SSID}}
		<dict>
			<key>PayloadDisplayName</key>
			<string>Wi-Fi</string>
			<key>PayloadIdentifier</key>
			<string>{{x .Ident}}.wifi</string>
			<key>PayloadType</key>
			<string>com.apple.wifi.managed</string>
			<key>PayloadUUID</key>
			<string>{{uuid}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>SSID_STR</key>
			<string>{{x .P.SSID}}</string>
			<key>HIDDEN_NETWORK</key>
			<false/>
			<key>AutoJoin</key>
			<true/>
			<key>EncryptionType</key>
			<string>Any</string>
			<key>EAPClientConfiguration</key>
			<dict>
				<key>AcceptEAPTypes</key>
				<array>
					<integer>21</integer>
				</array>
				<key>TTLSInnerAuthentication</key>
				<string>PAP</string>
				<key>UserName</key>
				<string>{{x .P.UID}}</string>
				<key>TLSTrustedServerNames</key>
				<array>
					<string>{{x .P.RadiusName}}</string>
				</array>
				<key>PayloadCertificateAnchorUUID</key>
				<array>
					<string>{{.CAUUID}}</string>
				</array>
			</dict>
		</dict>
{{- end}}
		<dict>
			<key>PayloadDisplayName</key>
			<string>VPN</string>
			<key>PayloadIdentifier</key>
			<string>{{x .Ident}}.vpn</string>
			<key>PayloadType</key>
			<string>com.apple.vpn.managed</string>
			<key>PayloadUUID</key>
			<string>{{uuid}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>UserDefinedName</key>
			<string>{{.Tunnel}}</string>
			<key>VPNType</key>
			<string>VPN</string>
			<key>VPNSubType</key>
			<string>com.wireguard.ios</string>
			<key>VendorConfig</key>
			<dict>
				<key>WgQuickConfig</key>
				<string>{{x .P.WireGuard}}</string>
			</dict>
			<key>VPN</key>
			<dict>
				<key>RemoteAddress</key>
				<string>{{x .P.Endpoint}}</string>
				<key>AuthenticationMethod</key>
				<string>Password</string>
			</dict>
		</dict>
	</array>
</dict>
</plist>
`))

// instructions is the text for the user, in the email and on paper. It never
// has the password, which is handed over in person.
func (p profile) instructions(pl Platform) (string, error) {
	t := androidTmpl
	if pl == IPhone {
		t = iphoneTmpl
	}
	var buf bytes.Buffer
	err := t.Execute(&buf, map[string]any{"P": p, "Tunnel": tunnelName})
	return buf.String(), err
}

var iphoneTmpl = template.Must(template.New("iphone").Parse(`Hi {{.P.Name}},

This sets up your iPhone for {{.P.Company}}: {{if .P.SSID}}the Wi-Fi, {{end}}the VPN and the certificate that lets the phone trust the company's pages.

Your username is {{.P.UID}}. You get your password separately, never by email.

1. Install the app WireGuard from the App Store.

2. Open the file company-phone.mobileconfig on the iPhone, in the Mail app or in Files, and choose Allow or iPhone if you are asked.

3. Open Settings and tap "Profile Downloaded" at the top (or General > VPN & Device Management). Tap Install. The phone says that the profile is not signed, which is expected.{{if .P.SSID}} If it asks for a Wi-Fi password, enter your password.{{end}}

4. Go to Settings > General > About > Certificate Trust Settings and turn on the certificate from {{.P.Company}}.

5. Open the WireGuard app once, so that it picks up the VPN.

At the office{{if .P.SSID}} the phone uses the Wi-Fi network {{.P.SSID}}{{else}} you do not need the VPN{{end}}. Elsewhere, turn on "{{.Tunnel}}" in the WireGuard app when you need the company's pages, and turn it off afterwards.

Then sign in at {{.P.SignIn}} and create a passkey.

The file is personal and gives access to the company's network. Do not forward it, and delete the email when you are done. If you lose the phone, tell IT right away or remove the phone at {{.P.VPNPage}}.
`))

var androidTmpl = template.Must(template.New("android").Parse(`Hi {{.P.Name}},

This sets up your Android phone for {{.P.Company}}: {{if .P.SSID}}the Wi-Fi, {{end}}the VPN and the certificate that lets the phone trust the company's pages. The menus can have slightly different names on your phone.

Your username is {{.P.UID}}. You get your password separately, never by email.

1. Save the files {{.Tunnel}}.conf and company-ca.crt on the phone.

2. Install the app WireGuard from Google Play. Open it, tap + and choose "Import from file or archive", then {{.Tunnel}}.conf. If you were given a QR code instead, choose "Scan from QR code".

3. Open Settings, search for "CA certificate" and install company-ca.crt. The phone warns that the certificate can be used to monitor traffic; choose Install anyway.
{{- if .P.SSID}}

4. Search in Settings for "Wi-Fi certificate" and install company-ca.crt there too, with the name company.

5. Connect to the Wi-Fi network {{.P.SSID}} with these settings:
   EAP method: TTLS
   Phase 2 authentication: PAP
   CA certificate: company
   Domain: {{.P.RadiusName}}
   Identity: {{.P.UID}}
   Anonymous identity: leave empty
   Password: your password
{{- end}}

Outside the office, turn on "{{.Tunnel}}" in the WireGuard app when you need the company's pages, and turn it off afterwards.

Then sign in at {{.P.SignIn}} and create a passkey.

The files are personal and give access to the company's network. Do not forward them, and delete the email when you are done. If you lose the phone, tell IT right away or remove the phone at {{.P.VPNPage}}.
`))
