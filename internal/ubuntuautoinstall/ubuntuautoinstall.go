// Package ubuntuautoinstall writes the answer file (autoinstall) for Ubuntu
// Desktop, so that the installation runs without questions (see ADR 0048).
package ubuntuautoinstall

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"text/template"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// AdminUser is the local administrator on the computers. Ubuntu reserves
// "admin" and "administrator" is easily mixed up with the Windows account.
const AdminUser = "localadmin"

// Options is what differs between installations.
type Options struct {
	ComputerName string `json:"computerName,omitempty"`
	// AdminPassword becomes the password of AdminUser.
	AdminPassword string `json:"-"`
	// ClientsURL is client management, for example https://clients.exempel.se.
	// The computer connects to it at the first boot.
	ClientsURL string `json:"clientsURL"`
	// CompanyCA is the company CA in PEM, which ClientsURL is checked against.
	CompanyCA string `json:"companyCA"`
}

// source is the installation in the ISO: the full desktop, with LibreOffice.
const source = "ubuntu-desktop"

var hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func (o Options) check() error {
	u, err := url.Parse(o.ClientsURL)
	block, _ := pem.Decode([]byte(o.CompanyCA))
	switch {
	case !hostname.MatchString(o.ComputerName):
		return fmt.Errorf("invalid computer name %q", o.ComputerName)
	case o.AdminPassword == "":
		return errors.New("the administrator password is missing")
	case err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(o.ClientsURL, "'\"` $;\\\n"):
		return errors.New("invalid address to client management")
	case block == nil:
		return errors.New("the company CA is missing")
	}
	return nil
}

type file struct {
	path, mode, content string
}

// connect fetches install.sh from client management. The script is not pinned
// with a checksum, since it changes with every version of the agent; it comes
// over HTTPS from a server that the company CA vouches for. Ubuntu Desktop has
// wget but not curl.
var connect = template.Must(template.New("connect").Parse(`#!/bin/sh
# Created by EmergencyCompany. Connects the computer to client management at the
# first boot and then removes itself.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
wget -q -T 30 -t 1 --ca-certificate=/etc/ec-connect/ca.crt -O "$tmp/install.sh" '{{.ClientsURL}}/install.sh'
sh "$tmp/install.sh"
systemctl disable ec-connect.service
rm -rf /etc/ec-connect /etc/systemd/system/ec-connect.service /usr/local/sbin/ec-connect
`))

// It is tried until it works: the computer may be started for the first time
// somewhere without the company network.
const connectUnit = `[Unit]
Description=Connect the computer to the company's client management
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ec-connect
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
`

// English texts with Swedish dates, numbers and paper, as on the Windows computers.
const localeFile = `LANG=en_GB.UTF-8
LC_TIME=sv_SE.UTF-8
LC_NUMERIC=sv_SE.UTF-8
LC_MONETARY=sv_SE.UTF-8
LC_PAPER=sv_SE.UTF-8
LC_MEASUREMENT=sv_SE.UTF-8
LC_ADDRESS=sv_SE.UTF-8
LC_TELEPHONE=sv_SE.UTF-8
LC_NAME=sv_SE.UTF-8
`

// Generate writes the answer file as cloud-init user data.
func Generate(o Options) ([]byte, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(o.AdminPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	var script bytes.Buffer
	if err := connect.Execute(&script, o); err != nil {
		return nil, err
	}
	var late []string
	for _, f := range []file{
		{"/etc/ec-connect/ca.crt", "0644", strings.TrimSpace(o.CompanyCA) + "\n"},
		{"/usr/local/sbin/ec-connect", "0755", script.String()},
		{"/etc/systemd/system/ec-connect.service", "0644", connectUnit},
		{"/etc/default/locale", "0644", localeFile},
	} {
		late = append(late, writeFile(f))
	}
	late = append(late,
		"curtin in-target --target=/target -- locale-gen en_GB.UTF-8 sv_SE.UTF-8",
		"curtin in-target --target=/target -- systemctl enable ec-connect.service")

	type m = map[string]any
	doc := m{"autoinstall": m{
		"version":  1,
		"locale":   "en_GB.UTF-8",
		"keyboard": m{"layout": "se"},
		"timezone": "Europe/Stockholm",
		"source":   m{"id": source},
		"identity": m{"hostname": o.ComputerName, "username": AdminUser, "realname": "Local administrator", "password": string(hash)},
		"ssh":      m{"install-server": false},
		// The system goes on the SSD if there is one, otherwise on the largest disk.
		"storage":       m{"layout": m{"name": "direct", "match": []m{{"ssd": true, "size": "largest"}, {"size": "largest"}}}},
		"updates":       "security",
		"late-commands": late,
		"shutdown":      "reboot",
	}}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append([]byte("#cloud-config\n# Created by EmergencyCompany.\n"), b...), nil
}

// writeFile is a shell command that writes f in the installed system.
func writeFile(f file) string {
	p := "/target" + f.path
	return fmt.Sprintf("mkdir -p \"$(dirname %s)\" && printf '%%s' '%s' > %s && chmod %s %s", p, strings.ReplaceAll(f.content, "'", `'\''`), p, f.mode, p)
}
