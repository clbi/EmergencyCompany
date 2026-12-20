// Package mattermost beskriver företagets chatt: Mattermost Team Edition med
// PostgreSQL, i två containrar på ett eget podman-nät. Inloggningen går via
// identitetstjänsten, som Team Edition ser som en GitLab-server (Team
// Edition kan bara logga in med e-post eller GitLab). Den första som loggar
// in blir systemadministratör i Mattermost.
package mattermost

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Standardimages. De ska finnas på USB-minnet (#18); annars hämtas de.
const (
	DefaultImage   = "docker.io/mattermost/mattermost-team-edition:10.11"
	DefaultDBImage = "docker.io/library/postgres:16-alpine"
	// mattermostUID är användaren i Mattermosts image.
	mattermostUID = 2000
	// postgresUID är postgres-användaren i alpine-imagen.
	postgresUID = 70
	network     = "ec"
	dbName      = "mattermost-db"
)

// Settings är det som behövs för att köra chatten.
type Settings struct {
	// SiteURL är chattens adress, t.ex. https://chatt.exempel.se.
	SiteURL string
	// BindIP och Port är var på värden chatten svarar (standard alla
	// adresser och 443).
	BindIP string
	Port   int
	// Issuer är identitetstjänstens adress; ClientID och ClientSecret är
	// chattens klient där (med GitLab-gränssnittet påslaget).
	Issuer       string
	ClientID     string
	ClientSecret string
	// DBPassword är databaslösenordet (från valvet).
	DBPassword string
	// CAPEM är företagets CA, som chatten litar på när den pratar med
	// identitetstjänsten. CertPEM och KeyPEM är chattens TLS-certifikat.
	CAPEM, CertPEM, KeyPEM string
	Image, DBImage         string
}

// RedirectURI är adressen som ska registreras för klienten i
// identitetstjänsten.
func RedirectURI(siteURL string) string {
	return strings.TrimSuffix(siteURL, "/") + "/signup/gitlab/complete"
}

// Workloads ger databasen och chatten.
func Workloads(s Settings) ([]agentapi.Workload, error) {
	u, err := url.Parse(s.SiteURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("SiteURL måste vara en https-adress, fick %q", s.SiteURL)
	}
	if s.Issuer == "" || s.ClientID == "" || s.ClientSecret == "" || s.DBPassword == "" {
		return nil, fmt.Errorf("identitetstjänst, klient och databaslösenord måste anges")
	}
	if s.CAPEM == "" || s.CertPEM == "" || s.KeyPEM == "" {
		return nil, fmt.Errorf("CA och TLS-certifikat måste anges")
	}
	if strings.ContainsAny(s.DBPassword, "@/:?#% ") {
		return nil, fmt.Errorf("databaslösenordet får inte innehålla tecken som måste kodas i en URL")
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
			"MM_EMAILSETTINGS_ENABLESIGNUPWITHEMAIL":               "false",
			"MM_EMAILSETTINGS_ENABLESIGNINWITHEMAIL":               "false",
			"MM_EMAILSETTINGS_ENABLESIGNINWITHUSERNAME":            "false",
			"MM_TEAMSETTINGS_ENABLEOPENSERVER":                     "true",
			"MM_SERVICESETTINGS_ENABLEONBOARDINGFLOW":              "false",
			"MM_LOGSETTINGS_CONSOLELEVEL":                          "INFO",
			"MM_LOCALIZATIONSETTINGS_DEFAULTSERVERLOCALE":          "sv",
			"MM_LOCALIZATIONSETTINGS_DEFAULTCLIENTLOCALE":          "sv",
			// Företagets CA läggs till systemets, så att Mattermost litar på
			// identitetstjänsten men fortfarande når internet.
			"SSL_CERT_DIR": "/etc/ssl/certs:/etc/ec",
		},
	}
	return []agentapi.Workload{db, app}, nil
}
