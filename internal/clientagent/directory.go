package clientagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Sign-in to an Ubuntu computer with the account in the company directory
// (ADR 0049), with SSSD.
const (
	// DirectoryCA is the CA of the directory's certificate, readable by everyone.
	DirectoryCA = EtcDir + "/directory-ca.crt"
	sssdConf    = "/etc/sssd/sssd.conf"
	// gdmSettings has the settings of the sign-in screen, a file per package.
	gdmSettings = "/usr/share/gdm/dconf"
	// firstDirectoryID is the lowest number the directory gives a user.
	firstDirectoryID = 10000
	// offlineDays is how long after the last sign-in with the directory the
	// computer accepts the password it remembers.
	offlineDays = 30
)

// directory sets the sign-in up. It only changes what differs, so that a local
// change is corrected at the next check-in.
func (u *Unix) directory(ctx context.Context, d *clientapi.Directory) error {
	if d == nil {
		return nil
	}
	if !u.has("apt-get") {
		return errors.New("only computers with apt are supported")
	}
	if !u.has("sssd") || !u.exists("/usr/share/pam-configs/sss") {
		packages := []string{"sssd-ldap", "libnss-sss", "libpam-sss"}
		if _, err := u.aptInstall(ctx, packages...); err != nil {
			// A new computer has no package lists yet.
			if _, err := u.run(ctx, "apt-get", "update"); err != nil {
				return err
			}
			if _, err := u.aptInstall(ctx, packages...); err != nil {
				return err
			}
		}
	}
	changed, err := u.writeIfChanged(DirectoryCA, []byte(d.CA), 0o644)
	if err != nil {
		return err
	}
	c, err := u.writeIfChanged(sssdConf, []byte(sssdConfig(d)), 0o600)
	if err != nil {
		return err
	}
	if changed = changed || c; !changed {
		// It may also have failed to start last time.
		_, err := u.run(ctx, "systemctl", "is-active", "--quiet", "sssd.service")
		changed = err != nil
	}
	if changed {
		if _, err := u.run(ctx, "systemctl", "enable", "sssd.service"); err != nil {
			return err
		}
		if _, err := u.run(ctx, "systemctl", "restart", "sssd.service"); err != nil {
			return err
		}
	}
	// The packages turn sss on in PAM themselves, but not the home directories.
	if !u.contains("/etc/pam.d/common-auth", "pam_sss.so") || !u.contains("/etc/pam.d/common-session", "pam_mkhomedir.so") {
		if _, err := u.run(ctx, "pam-auth-update", "--package", "--enable", "sss", "mkhomedir"); err != nil {
			return err
		}
	}
	return u.directoryAdmins(ctx, d.AdminGroup)
}

// directoryAdmins lets the administrators in the directory use sudo and the
// desktop's questions for an administrator, and makes the sign-in screen ask for
// a name instead of listing those who have used the computer.
func (u *Unix) directoryAdmins(ctx context.Context, group string) error {
	for _, f := range []struct {
		path, content string
		mode          os.FileMode
	}{
		{"/etc/sudoers.d/61-ec-directory", "# Created by ec-klient (EmergencyCompany).\n%" + group + " ALL=(ALL:ALL) ALL\n", 0o440},
		// Before Ubuntu's own rule, which only has the group sudo.
		{"/etc/polkit-1/rules.d/40-ec-directory.rules", "// Created by ec-klient (EmergencyCompany).\n" +
			"polkit.addAdminRule(function(action, subject) {\n    return [\"unix-group:sudo\", \"unix-group:" + group + "\"];\n});\n", 0o644},
	} {
		if _, err := u.writeIfChanged(f.path, []byte(f.content), f.mode); err != nil {
			return err
		}
	}
	if !u.exists(gdmSettings) {
		return nil // no desktop, or another one
	}
	changed, err := u.writeIfChanged(gdmSettings+"/95-ec-directory",
		[]byte("# Created by ec-klient (EmergencyCompany).\n[org/gnome/login-screen]\ndisable-user-list=true\n"), 0o644)
	if err != nil || !changed {
		return err
	}
	// GDM runs it too, each time it starts.
	_, err = u.run(ctx, "/usr/share/gdm/generate-config")
	return err
}

func (u *Unix) exists(path string) bool {
	_, err := os.Stat(u.p(path))
	return err == nil
}

func (u *Unix) contains(path, text string) bool {
	b, err := os.ReadFile(u.p(path))
	return err == nil && strings.Contains(string(b), text)
}

// sssdConfig is the configuration of SSSD. The values are checked by client
// management's ValidateEnvironment.
//
// Everyone gets a group of their own (auto_private_groups), whose number is the
// user's. The directory gives the computers that number as everyone's first
// group. A disabled account
// is refused by the directory when the password is checked, and by the access
// check for sign-ins without a password.
func sssdConfig(d *clientapi.Directory) string {
	return fmt.Sprintf(`# Created by ec-klient (EmergencyCompany).
[sssd]
domains = company

[nss]
# A group in the directory with one of these names must not give more rights.
filter_groups = root, sudo, admin, adm, shadow, disk, docker, lxd, libvirt

[pam]
offline_credentials_expiration = %d

[domain/company]
id_provider = ldap
auth_provider = ldap
chpass_provider = none
access_provider = ldap
ldap_access_order = expire
ldap_account_expire_policy = rhds
ldap_uri = %s
ldap_search_base = %s
ldap_default_bind_dn = %s
ldap_default_authtok = %s
ldap_tls_cacert = %s
ldap_tls_reqcert = demand
ldap_schema = rfc2307
ldap_referrals = false
min_id = %d
auto_private_groups = true
cache_credentials = true
`, offlineDays, d.URL, d.BaseDN, d.BindDN, d.BindPassword, DirectoryCA, firstDirectoryID)
}
