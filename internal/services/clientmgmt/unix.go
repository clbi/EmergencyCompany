package clientmgmt

// Mac and Linux (ADR 0015): the installation script install.sh and the profile
// company.mobileconfig.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

// validUnixAgent is the agents for Mac and Linux among the built-in files.
var validUnixAgent = regexp.MustCompile(`^(ec-klient|socd-agent)-(linux|darwin)-(amd64|arm64)$`)

// UnixPlatforms are the platforms install.sh can install on.
var UnixPlatforms = []string{"linux-amd64", "linux-arm64", "darwin-arm64", "darwin-amd64"}

// InstallScript is install.sh, which runs with sudo on a Mac or
// Linux computer: it installs the company CA and the client agent.
func (s *Server) InstallScript() ([]byte, error) {
	type agent struct{ Platform, SHA256 string }
	var agents []agent
	for _, p := range UnixPlatforms {
		if sum, err := s.fileHash(filepath.Join(s.UnixDir, "ec-klient-"+p)); err == nil {
			agents = append(agents, agent{p, sum})
		}
	}
	if len(agents) == 0 {
		return nil, errors.New("the client agent for Mac and Linux is missing")
	}
	var buf bytes.Buffer
	err := installTmpl.Execute(&buf, map[string]any{
		"CA": strings.TrimSpace(string(s.CompanyCA)), "URL": strings.TrimRight(s.BaseURL, "/"), "Token": s.Token, "Agents": agents,
	})
	return buf.Bytes(), err
}

// The script is POSIX sh, so that it works with both Linux sh and macOS /bin/sh.
// The agent is fetched over HTTPS with the company CA and checked against its
// SHA-256; the script itself is checked by whoever runs it (the conductor shows
// the checksum).
var installTmpl = template.Must(template.New("install").Parse(`#!/bin/sh
# Created by EmergencyCompany's client management. Installs the company CA and
# the client agent ec-klient on a Mac or Linux computer. Run with sudo.
set -eu
if [ "$(id -u)" != 0 ]; then echo "Run the script with sudo: sudo sh $0" >&2; exit 1; fi
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "Only Mac and Linux are supported." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unknown processor $(uname -m)." >&2; exit 1 ;;
esac
case "$os-$arch" in
{{- range .Agents}}
  {{.Platform}}) sum={{.SHA256}} ;;
{{- end}}
  *) echo "The client agent does not exist for $os-$arch." >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ca.crt" <<'EOF_CA'
{{.CA}}
EOF_CA

echo "Installing the company CA"
if [ "$os" = darwin ]; then
  security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$tmp/ca.crt"
elif command -v update-ca-certificates >/dev/null 2>&1; then
  install -D -m 0644 "$tmp/ca.crt" /usr/local/share/ca-certificates/ec-foretags-ca.crt
  update-ca-certificates >/dev/null
elif command -v update-ca-trust >/dev/null 2>&1; then
  install -D -m 0644 "$tmp/ca.crt" /etc/pki/ca-trust/source/anchors/ec-foretags-ca.crt
  update-ca-trust extract
else
  echo "Found neither update-ca-certificates nor update-ca-trust; the agent trusts the CA anyway." >&2
fi

# Ubuntu Desktop has wget but not curl.
fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --cacert "$tmp/ca.crt" -o "$1" "$2"
  else
    wget -q -t 1 --ca-certificate="$tmp/ca.crt" -O "$1" "$2"
  fi
}

echo "Fetching the client agent"
i=0
until fetch "$tmp/ec-klient" "{{.URL}}/agent/ec-klient-$os-$arch"; do
  i=$((i + 1))
  if [ "$i" -ge 10 ]; then echo "Could not fetch the client agent." >&2; exit 1; fi
  sleep 5
done
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/ec-klient" | cut -d' ' -f1)
else
  got=$(shasum -a 256 "$tmp/ec-klient" | cut -d' ' -f1)
fi
if [ "$got" != "$sum" ]; then echo "Wrong checksum for the client agent." >&2; exit 1; fi
chmod 0755 "$tmp/ec-klient"
"$tmp/ec-klient" install -server '{{.URL}}' -token '{{.Token}}' -ca "$tmp/ca.crt"

if [ "$os" = darwin ]; then
  # Wi-Fi and the CA for the browsers come in a profile, which the user
  # approves in System Settings.
  curl -fsS --cacert "$tmp/ca.crt" -o /Users/Shared/company.mobileconfig "{{.URL}}/company.mobileconfig" &&
    if [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" open /Users/Shared/company.mobileconfig || true; fi
  echo "Approve the profile \"Company network\" in System Settings > General > Device Management (or Privacy & Security > Profiles)."
fi
echo "Done. The computer shows in client management within a minute."
`))

// MobileConfig is the profile for Mac: the company CA and, if the conductor
// has told about it, Wi-Fi with EAP-TTLS against RADIUS. The profile is not
// signed; the user approves it in System Settings.
func (s *Server) MobileConfig() ([]byte, error) {
	block, _ := pem.Decode(s.CompanyCA)
	if block == nil {
		return nil, errors.New("the company CA is missing")
	}
	host := "clients"
	if u, err := url.Parse(s.BaseURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	// Identifiers and UUIDs depend only on the address and the network, so that a new
	// version of the profile replaces the old one.
	ident := reverse(host)
	caUUID := uuidFrom(ident, "ca")
	data := map[string]any{
		"Ident": ident, "ProfileUUID": uuidFrom(ident, "profil"), "CAUUID": caUUID, "Host": host,
		"CA": base64.StdEncoding.EncodeToString(block.Bytes),
	}
	if w := s.Store.Environment().Wifi; w != nil {
		data["Wifi"] = w
		data["WifiUUID"] = uuidFrom(ident, "wifi:"+w.SSID)
	}
	var buf bytes.Buffer
	if err := mobileTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// reverse turns clients.exempel.se into se.exempel.clients.
func reverse(host string) string {
	p := strings.Split(host, ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

func uuidFrom(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	h[6] = (h[6] & 0x0f) | 0x50 // version 5-liknande
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// The values in the template are checked by ValidateEnvironment or are base64,
// but html/template is not used since plist is not HTML; therefore
// ValidateEnvironment accepts no characters that need encoding in XML.
var mobileTmpl = template.Must(template.New("mobileconfig").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>Company network</string>
	<key>PayloadDescription</key>
	<string>The company CA{{if .Wifi}} and the Wi-Fi network {{.Wifi.SSID}}{{end}}, from client management at {{.Host}}.</string>
	<key>PayloadIdentifier</key>
	<string>{{.Ident}}</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{{.ProfileUUID}}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadDisplayName</key>
			<string>Company CA</string>
			<key>PayloadIdentifier</key>
			<string>{{.Ident}}.ca</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{{.CAUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadContent</key>
			<data>{{.CA}}</data>
		</dict>
{{- if .Wifi}}
		<dict>
			<key>PayloadDisplayName</key>
			<string>Wi-Fi {{.Wifi.SSID}}</string>
			<key>PayloadIdentifier</key>
			<string>{{.Ident}}.wifi</string>
			<key>PayloadType</key>
			<string>com.apple.wifi.managed</string>
			<key>PayloadUUID</key>
			<string>{{.WifiUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>SSID_STR</key>
			<string>{{.Wifi.SSID}}</string>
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
				<key>TLSTrustedServerNames</key>
				<array>
					<string>{{.Wifi.ServerName}}</string>
				</array>
				<key>PayloadCertificateAnchorUUID</key>
				<array>
					<string>{{.CAUUID}}</string>
				</array>
			</dict>
		</dict>
{{- end}}
	</array>
</dict>
</plist>
`))
