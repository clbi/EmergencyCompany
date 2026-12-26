package mail

import (
	"errors"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// DefaultServerImage is on the USB stick (image/avbilder.txt); otherwise it is
// pulled. Stalwart keeps its settings in its database and upgrades it at the
// start of a new version, so it stays on one minor version.
const DefaultServerImage = "docker.io/stalwartlabs/stalwart:v1.3"

// stalwartUID is the user in the image.
const stalwartUID = 2000

// The names of the workloads and their podman network.
const (
	ServerWorkload = "mail"
	WebWorkload    = "webmail"
	Network        = "ec-mail"
)

// Settings is what the mail server needs.
type Settings struct {
	Domain string
	// Host is the mail server's name. The programs reach each other by it.
	Host string
	// Address is the service's own address in the company network, where the
	// staff's mail programs connect. Mail from the internet comes in on all of
	// the host's addresses.
	Address   string
	Directory Directory
	// DirectoryPassword is the password for Directory.BindDN.
	DirectoryPassword string
	AdminPassword     string
	RelayPassword     string
	DKIMKey           string
	// DirectoryCAPEM is the CA that issued the directory's certificate.
	DirectoryCAPEM  string
	CertPEM, KeyPEM string
	ServerImage     string
}

// Workload returns the mail server. This package's service runs beside it on the
// same network.
func Workload(s Settings) (agentapi.Workload, error) {
	for _, v := range []string{s.Domain, s.Host, s.Address, s.Directory.URL, s.DirectoryPassword, s.AdminPassword, s.DKIMKey, s.DirectoryCAPEM, s.CertPEM, s.KeyPEM} {
		if v == "" {
			return agentapi.Workload{}, errors.New("a setting for the mail server is missing")
		}
	}
	if s.ServerImage == "" {
		s.ServerImage = DefaultServerImage
	}
	files := map[string]string{
		"config.json": `{"@type":"RocksDb","path":"/data/db"}`,
		"tls.crt":     s.CertPEM, "tls.key": s.KeyPEM, "dkim.key": s.DKIMKey,
		"directory.password": s.DirectoryPassword, "directory-ca.crt": s.DirectoryCAPEM,
	}
	if s.RelayPassword != "" {
		files["relay.password"] = s.RelayPassword
	}
	return agentapi.Workload{
		Name: ServerWorkload, Kind: agentapi.Container, Image: s.ServerImage, Network: Network, Alias: s.Host,
		Data: true, Owner: stalwartUID, Files: files, Args: []string{"--config", "/etc/ec/config.json"},
		Env: map[string]string{
			"STALWART_HOSTNAME":       s.Host,
			"STALWART_RECOVERY_ADMIN": AdminUser + ":" + s.AdminPassword,
		},
		Ports: []agentapi.Port{
			{Host: 25, Container: 25},
			{HostIP: s.Address, Host: 465, Container: 465},
			{HostIP: s.Address, Host: 993, Container: 993},
		},
	}, nil
}
