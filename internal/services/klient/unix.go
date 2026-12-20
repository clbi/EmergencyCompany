package klient

// Mac och Linux (ADR 0015): installationsskriptet install.sh och profilen
// foretaget.mobileconfig.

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

// validUnixAgent är agenterna för Mac och Linux bland de inbyggda filerna.
var validUnixAgent = regexp.MustCompile(`^(ec-klient|socd-agent)-(linux|darwin)-(amd64|arm64)$`)

// UnixPlatforms är plattformarna som install.sh kan installera på.
var UnixPlatforms = []string{"linux-amd64", "linux-arm64", "darwin-arm64", "darwin-amd64"}

// InstallScript är install.sh, som körs med sudo på en Mac eller
// Linux-dator: det installerar företagets CA och klientagenten.
func (s *Server) InstallScript() ([]byte, error) {
	type agent struct{ Platform, SHA256 string }
	var agents []agent
	for _, p := range UnixPlatforms {
		if sum, err := s.fileHash(filepath.Join(s.UnixDir, "ec-klient-"+p)); err == nil {
			agents = append(agents, agent{p, sum})
		}
	}
	if len(agents) == 0 {
		return nil, errors.New("klientagenten för Mac och Linux saknas")
	}
	var buf bytes.Buffer
	err := installTmpl.Execute(&buf, map[string]any{
		"CA": strings.TrimSpace(string(s.CompanyCA)), "URL": strings.TrimRight(s.BaseURL, "/"), "Token": s.Token, "Agents": agents,
	})
	return buf.Bytes(), err
}

// Skriptet är POSIX sh, så att det går med både Linux sh och macOS /bin/sh.
// Agenten hämtas över HTTPS med företagets CA och kontrolleras mot sin
// SHA-256; skriptet självt kontrolleras av den som kör det (dirigenten visar
// kontrollsumman).
var installTmpl = template.Must(template.New("install").Parse(`#!/bin/sh
# Skapad av EmergencyCompanys klienthantering. Installerar företagets CA och
# klientagenten ec-klient på en Mac eller Linux-dator. Kör med sudo.
set -eu
if [ "$(id -u)" != 0 ]; then echo "Kör skriptet med sudo: sudo sh $0" >&2; exit 1; fi
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "Bara Mac och Linux stöds." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Okänd processor $(uname -m)." >&2; exit 1 ;;
esac
case "$os-$arch" in
{{- range .Agents}}
  {{.Platform}}) sum={{.SHA256}} ;;
{{- end}}
  *) echo "Klientagenten finns inte för $os-$arch." >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ca.crt" <<'EOF_CA'
{{.CA}}
EOF_CA

echo "Installerar företagets CA"
if [ "$os" = darwin ]; then
  security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$tmp/ca.crt"
elif command -v update-ca-certificates >/dev/null 2>&1; then
  install -D -m 0644 "$tmp/ca.crt" /usr/local/share/ca-certificates/ec-foretags-ca.crt
  update-ca-certificates >/dev/null
elif command -v update-ca-trust >/dev/null 2>&1; then
  install -D -m 0644 "$tmp/ca.crt" /etc/pki/ca-trust/source/anchors/ec-foretags-ca.crt
  update-ca-trust extract
else
  echo "Hittar varken update-ca-certificates eller update-ca-trust; agenten litar på CA:n ändå." >&2
fi

echo "Hämtar klientagenten"
i=0
until curl -fsS --cacert "$tmp/ca.crt" -o "$tmp/ec-klient" "{{.URL}}/agent/ec-klient-$os-$arch"; do
  i=$((i + 1))
  if [ "$i" -ge 10 ]; then echo "Kunde inte hämta klientagenten." >&2; exit 1; fi
  sleep 5
done
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/ec-klient" | cut -d' ' -f1)
else
  got=$(shasum -a 256 "$tmp/ec-klient" | cut -d' ' -f1)
fi
if [ "$got" != "$sum" ]; then echo "Fel kontrollsumma för klientagenten." >&2; exit 1; fi
chmod 0755 "$tmp/ec-klient"
"$tmp/ec-klient" install -server '{{.URL}}' -token '{{.Token}}' -ca "$tmp/ca.crt"

if [ "$os" = darwin ]; then
  # Wi-Fi och CA:n för webbläsarna kommer i en profil, som användaren
  # godkänner i Systeminställningar.
  curl -fsS --cacert "$tmp/ca.crt" -o /Users/Shared/foretaget.mobileconfig "{{.URL}}/foretaget.mobileconfig" &&
    if [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" open /Users/Shared/foretaget.mobileconfig || true; fi
  echo "Godkänn profilen \"Företagets nät\" i Systeminställningar > Allmänt > Enhetshantering (eller Integritet och säkerhet > Profiler)."
fi
echo "Klart. Datorn syns i klienthanteringen inom en minut."
`))

// MobileConfig är profilen för Mac: företagets CA och, om dirigenten
// berättat om det, Wi-Fi med EAP-TTLS mot RADIUS. Profilen är inte
// signerad; användaren godkänner den i Systeminställningar.
func (s *Server) MobileConfig() ([]byte, error) {
	block, _ := pem.Decode(s.CompanyCA)
	if block == nil {
		return nil, errors.New("företagets CA saknas")
	}
	host := "klient"
	if u, err := url.Parse(s.BaseURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	// Identifierare och UUID:n beror bara på adressen och nätet, så att en ny
	// version av profilen ersätter den gamla.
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

// reverse gör klient.exempel.se till se.exempel.klient.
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

// Värdena i mallen är kontrollerade av ValidateEnvironment eller är base64,
// men html/template används inte eftersom plist inte är HTML; därför
// godtar ValidateEnvironment inga tecken som behöver kodas i XML.
var mobileTmpl = template.Must(template.New("mobileconfig").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>Företagets nät</string>
	<key>PayloadDescription</key>
	<string>Företagets CA{{if .Wifi}} och Wi-Fi-nätet {{.Wifi.SSID}}{{end}}, från klienthanteringen på {{.Host}}.</string>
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
			<string>Företagets CA</string>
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
