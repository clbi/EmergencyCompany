package mail

import (
	"errors"
	"fmt"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Default images. They are on the USB stick (image/avbilder.txt); otherwise
// they are pulled. Stalwart keeps its settings in its database and upgrades
// it at the start of a new version, so it stays on one minor version.
const (
	DefaultServerImage  = "docker.io/stalwartlabs/stalwart:v1.3"
	DefaultWebmailImage = "docker.io/roundcube/roundcubemail:1.7.x-apache"

	// stalwartUID and wwwUID are the users in the images.
	stalwartUID = 2000
	wwwUID      = 33
)

// The names of the workloads and their podman network.
const (
	ServerWorkload    = "mail"
	RoundcubeWorkload = "roundcube"
	WebWorkload       = "webmail"
	Network           = "ec-mail"
)

// Settings is what the mail server and Roundcube need.
type Settings struct {
	Company string
	Domain  string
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
	// WebmailKey encrypts Roundcube's sessions, 24 characters.
	WebmailKey string
	// CAPEM is the company's CA and DirectoryCAPEM the one that issued the
	// directory's certificate.
	CAPEM, DirectoryCAPEM string
	CertPEM, KeyPEM       string
	ServerImage           string
	WebmailImage          string
}

// Workloads returns the mail server and Roundcube. This package's service runs
// beside them on the same network.
func Workloads(s Settings) ([]agentapi.Workload, error) {
	for _, v := range []string{s.Domain, s.Host, s.Address, s.Directory.URL, s.DirectoryPassword, s.AdminPassword, s.DKIMKey, s.CAPEM, s.DirectoryCAPEM, s.CertPEM, s.KeyPEM} {
		if v == "" {
			return nil, errors.New("a setting for the mail server is missing")
		}
	}
	if len(s.WebmailKey) != 24 {
		return nil, errors.New("the webmail's key must have 24 characters")
	}
	if s.ServerImage == "" {
		s.ServerImage = DefaultServerImage
	}
	if s.WebmailImage == "" {
		s.WebmailImage = DefaultWebmailImage
	}
	files := map[string]string{
		"config.json": `{"@type":"RocksDb","path":"/data/db"}`,
		"tls.crt":     s.CertPEM, "tls.key": s.KeyPEM, "dkim.key": s.DKIMKey,
		"directory.password": s.DirectoryPassword, "directory-ca.crt": s.DirectoryCAPEM,
	}
	if s.RelayPassword != "" {
		files["relay.password"] = s.RelayPassword
	}
	server := agentapi.Workload{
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
	}
	webmail := agentapi.Workload{
		Name: RoundcubeWorkload, Kind: agentapi.Container, Image: s.WebmailImage, Network: Network,
		Data: true, DataPath: "/var/roundcube/db", Owner: wwwUID,
		Files: map[string]string{"roundcube.php": roundcubeConfig(s), "ca.crt": s.CAPEM, "directory-ca.crt": s.DirectoryCAPEM, "ec_groups.php": groupsPlugin},
		Args:  []string{"sh", "-c", roundcubeStart},
		Env: map[string]string{
			"ROUNDCUBEMAIL_DEFAULT_HOST":        "ssl://" + s.Host,
			"ROUNDCUBEMAIL_DEFAULT_PORT":        "993",
			"ROUNDCUBEMAIL_SMTP_SERVER":         "ssl://" + s.Host,
			"ROUNDCUBEMAIL_SMTP_PORT":           "465",
			"ROUNDCUBEMAIL_DES_KEY":             s.WebmailKey,
			"ROUNDCUBEMAIL_PLUGINS":             "http_authentication,ec_groups,new_user_identity,archive,zipdownload,markasjunk,attachment_reminder",
			"ROUNDCUBEMAIL_UPLOAD_MAX_FILESIZE": "25M",
			"LDAPTLS_CACERT":                    "/etc/ec/directory-ca.crt",
		},
	}
	return []agentapi.Workload{server, webmail}, nil
}

// roundcubeStart puts the settings and the plugin where the image looks for
// them. The program is copied to /var/www/html at the first start; at the next
// one the image would update it from the internet, so it is copied again.
const roundcubeStart = `set -e
mkdir -p /var/roundcube/config /usr/src/roundcubemail/plugins/ec_groups
ln -sf /etc/ec/roundcube.php /var/roundcube/config/
ln -sf /etc/ec/ec_groups.php /usr/src/roundcubemail/plugins/ec_groups/
find /var/www/html -mindepth 1 -delete
exec /docker-entrypoint.sh apache2-foreground`

// groupsPlugin shows the groups' shared mailboxes without anybody having to
// subscribe to them.
const groupsPlugin = `<?php
class ec_groups extends rcube_plugin
{
    public function init()
    {
        $this->add_hook('storage_folders', function ($args) {
            if ($args['mode'] == 'LSUB') {
                $args['folders'] = rcmail::get_instance()->get_storage()->list_folders($args['root'], $args['name'], $args['filter']);
            }
            return $args;
        });
    }
}
`

// roundcubeConfig is the settings that the image has no variables for.
func roundcubeConfig(s Settings) string {
	tls := `['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'cafile' => '/etc/ec/ca.crt']]`
	set := func(k, v string) string { return fmt.Sprintf("$config['%s'] = %s;\n", k, v) }
	return "<?php\n" +
		set("imap_conn_options", tls) +
		set("smtp_conn_options", tls) +
		set("use_https", "true") +
		set("product_name", php(s.Company+" webmail")) +
		set("check_all_folders", "true") +
		set("junk_mbox", "'Junk Mail'") +
		set("sent_mbox", "'Sent Items'") +
		set("trash_mbox", "'Deleted Items'") +
		set("drafts_mbox", "'Drafts'") +
		// Everyone in the directory, as suggestions when an address is written.
		set("ldap_public", "['company' => ["+strings.Join([]string{
			"'name' => " + php(s.Company),
			"'hosts' => [" + php(s.Directory.URL) + "]",
			"'user_specific' => false",
			"'base_dn' => " + php(s.Directory.BaseDN),
			"'bind_dn' => " + php(s.Directory.BindDN),
			"'bind_pass' => " + php(s.DirectoryPassword),
			"'writable' => false",
			"'search_fields' => ['name', 'email']",
			// The address people know comes first; it becomes the sender.
			"'fieldmap' => ['name' => 'cn', 'surname' => 'sn', 'firstname' => 'givenName', 'email' => 'ecMailAlias:*', 'email:other' => 'ecMailbox:*', 'phone:work' => 'telephoneNumber', 'jobtitle' => 'title']",
			"'sort' => 'cn'",
			"'scope' => 'sub'",
			"'filter' => '(&(ecMailbox=*)(!(nsAccountLock=TRUE)))'",
			"'fuzzy_search' => true",
		}, ", ")+"]]") +
		set("autocomplete_addressbooks", "['sql', 'company']") +
		set("new_user_identity_addressbook", "'company'") +
		set("new_user_identity_match", "'email'")
}

// php is s as a string in PHP.
func php(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}
