// Package mattermost describes the company's chat: Mattermost Team Edition with
// PostgreSQL, in two containers on their own podman network. Sign-in goes via
// the identity service, which Team Edition sees as a GitLab server (Team
// Edition can only sign in with email or GitLab). The first one to sign
// in becomes system administrator in Mattermost.
package mattermost

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Default images. They should be on the USB stick (#18); otherwise they are pulled.
const (
	DefaultImage   = "docker.io/mattermost/mattermost-team-edition:10.11"
	DefaultDBImage = "docker.io/library/postgres:16-alpine"
	// mattermostUID is the user in Mattermost's image.
	mattermostUID = 2000
	// postgresUID is the postgres user in the alpine image.
	postgresUID = 70
	network     = "ec"
	dbName      = "mattermost-db"
)

// Settings is what is needed to run the chat.
type Settings struct {
	// SiteURL is the chat's address, e.g. https://chat.example.com.
	SiteURL string
	// BindIP and Port are where on the host the chat answers (by default all
	// addresses and 443).
	BindIP string
	Port   int
	// Issuer is the identity service's address; ClientID and ClientSecret are
	// the chat's client there (with the GitLab interface turned on).
	Issuer       string
	ClientID     string
	ClientSecret string
	// DBPassword is the database password (from the vault).
	DBPassword string
	// CAPEM is the company's CA, which the chat trusts when it talks to the
	// identity service. CertPEM and KeyPEM are the chat's TLS certificate.
	CAPEM, CertPEM, KeyPEM string
	Image, DBImage         string
}

// RedirectURI is the address to register for the client in the
// identity service.
func RedirectURI(siteURL string) string {
	return strings.TrimSuffix(siteURL, "/") + "/signup/gitlab/complete"
}

// Workloads returns the database and the chat.
func Workloads(s Settings) ([]agentapi.Workload, error) {
	u, err := url.Parse(s.SiteURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("SiteURL must be an https address, got %q", s.SiteURL)
	}
	if s.Issuer == "" || s.ClientID == "" || s.ClientSecret == "" || s.DBPassword == "" {
		return nil, fmt.Errorf("identity service, client and database password must be given")
	}
	if s.CAPEM == "" || s.CertPEM == "" || s.KeyPEM == "" {
		return nil, fmt.Errorf("CA and TLS certificate must be given")
	}
	if strings.ContainsAny(s.DBPassword, "@/:?#% ") {
		return nil, fmt.Errorf("the database password must not contain characters that need encoding in a URL")
	}
	if s.Image == "" {
		s.Image = DefaultImage
	}
	if s.DBImage == "" {
		s.DBImage = DefaultDBImage
	}
	if s.Port == 0 {
		s.Port = 443
	}
	issuer := strings.TrimSuffix(s.Issuer, "/")
	db := agentapi.Workload{
		Name: dbName, Kind: agentapi.Container, Image: s.DBImage, Network: network, Data: true, Owner: postgresUID,
		Env: map[string]string{
			"POSTGRES_USER":     "mattermost",
			"POSTGRES_PASSWORD": s.DBPassword,
			"POSTGRES_DB":       "mattermost",
			"PGDATA":            "/data/pgdata",
		},
	}
	app := agentapi.Workload{
		Name: "mattermost", Kind: agentapi.Container, Image: s.Image, Network: network, Data: true, Owner: mattermostUID,
		Files: map[string]string{"ca.crt": s.CAPEM, "tls.crt": s.CertPEM, "tls.key": s.KeyPEM},
		Ports: []agentapi.Port{{HostIP: s.BindIP, Host: s.Port, Container: 8065}},
		Env: map[string]string{
			"MM_SQLSETTINGS_DRIVERNAME":                            "postgres",
			"MM_SQLSETTINGS_DATASOURCE":                            fmt.Sprintf("postgres://mattermost:%s@ec-%s:5432/mattermost?sslmode=disable&connect_timeout=10", s.DBPassword, dbName),
			"MM_SERVICESETTINGS_SITEURL":                           strings.TrimSuffix(s.SiteURL, "/"),
			"MM_SERVICESETTINGS_LISTENADDRESS":                     ":8065",
			"MM_SERVICESETTINGS_CONNECTIONSECURITY":                "TLS",
			"MM_SERVICESETTINGS_TLSCERTFILE":                       "/etc/ec/tls.crt",
			"MM_SERVICESETTINGS_TLSKEYFILE":                        "/etc/ec/tls.key",
			"MM_SERVICESETTINGS_ENABLEINSECUREOUTGOINGCONNECTIONS": "false",
			"MM_FILESETTINGS_DIRECTORY":                            "/data/files/",
			"MM_GITLABSETTINGS_ENABLE":                             "true",
			"MM_GITLABSETTINGS_ID":                                 s.ClientID,
			"MM_GITLABSETTINGS_SECRET":                             s.ClientSecret,
			"MM_GITLABSETTINGS_AUTHENDPOINT":                       issuer + "/authorize",
			"MM_GITLABSETTINGS_TOKENENDPOINT":                      issuer + "/token",
			"MM_GITLABSETTINGS_USERAPIENDPOINT":                    issuer + "/api/v4/user",
			// Mattermost's free edition only has the GitLab button for single
			// sign-on, so the button says GitLab although it goes to the
			// company's sign-in service. The login page says so.
			"MM_TEAMSETTINGS_ENABLECUSTOMBRAND":           "true",
			"MM_TEAMSETTINGS_CUSTOMDESCRIPTIONTEXT":       "Sign in with your company account: press GitLab. It takes you to the company's sign-in service, not to GitLab.",
			"MM_EMAILSETTINGS_ENABLESIGNUPWITHEMAIL":      "false",
			"MM_EMAILSETTINGS_ENABLESIGNINWITHEMAIL":      "false",
			"MM_EMAILSETTINGS_ENABLESIGNINWITHUSERNAME":   "false",
			"MM_TEAMSETTINGS_ENABLEOPENSERVER":            "true",
			"MM_SERVICESETTINGS_ENABLEONBOARDINGFLOW":     "false",
			"MM_LOGSETTINGS_CONSOLELEVEL":                 "INFO",
			"MM_LOCALIZATIONSETTINGS_DEFAULTSERVERLOCALE": "sv",
			"MM_LOCALIZATIONSETTINGS_DEFAULTCLIENTLOCALE": "sv",
			// The company's CA is added to the system's, so that Mattermost trusts
			// the identity service but still reaches the internet.
			"SSL_CERT_DIR": "/etc/ssl/certs:/etc/ec",
		},
	}
	return []agentapi.Workload{db, app}, nil
}
