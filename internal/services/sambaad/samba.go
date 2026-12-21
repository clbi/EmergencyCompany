package sambaad

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// JoinAccount is the account Windows computers are joined to the domain with.
const JoinAccount = "ec-join"

// Runner runs a command and gives the output. Replaceable in tests.
type Runner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

// Samba runs Samba's command-line tools against a domain in Dir.
type Samba struct {
	Dir   string // targetdir for the provisioning, for example /data/samba
	Realm string // AD.EXEMPEL.SE
	Run   Runner
}

func (s *Samba) conf() string   { return filepath.Join(s.Dir, "etc", "smb.conf") }
func (s *Samba) samLDB() string { return filepath.Join(s.Dir, "private", "sam.ldb") }
func (s *Samba) baseDN() string { return BaseDN(s.Realm) }
func (s *Samba) userDN(uid string) string {
	return "CN=" + escapeDN(uid) + ",CN=Users," + s.baseDN()
}

// Provisioned says whether the domain has already been created.
func (s *Samba) Provisioned() bool {
	_, err := os.Stat(s.samLDB())
	return err == nil
}

// BaseDN gives the domain's base DN, for example DC=ad,DC=exempel,DC=se.
func BaseDN(realm string) string {
	parts := strings.Split(strings.ToLower(realm), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

func escapeDN(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `,`, `\,`, `+`, `\+`, `"`, `\"`, `<`, `\<`, `>`, `\>`, `;`, `\;`, `=`, `\=`)
	return r.Replace(v)
}

func (s *Samba) tool(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	return s.Run(ctx, stdin, "samba-tool", append(args, "--configfile="+s.conf())...)
}

// ProvisionOptions is what is needed to create the domain.
type ProvisionOptions struct {
	NetBIOS       string
	HostName      string
	IP            string
	DNSForwarder  string
	AdminPassword string
}

// Provision creates the domain and sets password rules that suit the sync:
// the directory decides the passwords, so AD should require neither complexity,
// history nor changes.
func (s *Samba) Provision(ctx context.Context, o ProvisionOptions) error {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return err
	}
	args := []string{"domain", "provision",
		"--realm=" + strings.ToUpper(s.Realm), "--domain=" + strings.ToUpper(o.NetBIOS),
		"--server-role=dc", "--dns-backend=SAMBA_INTERNAL", "--use-rfc2307",
		"--host-name=" + o.HostName, "--host-ip=" + o.IP,
		"--targetdir=" + s.Dir,
		"--adminpass=" + o.AdminPassword,
		// Only the domain's address: with the host's network the directory already
		// listens on 389 and DNS on 53 on all other addresses.
		"--option=interfaces = " + o.IP,
		"--option=bind interfaces only = yes",
	}
	if o.DNSForwarder != "" {
		args = append(args, "--option=dns forwarder = "+o.DNSForwarder)
	}
	if _, err := s.Run(ctx, "", "samba-tool", args...); err != nil {
		return fmt.Errorf("provision the domain: %w", err)
	}
	if _, err := s.tool(ctx, "", "domain", "passwordsettings", "set",
		"--complexity=off", "--history-length=0", "--min-pwd-age=0", "--max-pwd-age=0", "--min-pwd-length=8"); err != nil {
		return fmt.Errorf("password rules: %w", err)
	}
	return nil
}

// Krb5Conf gives the krb5.conf that the provisioning wrote.
func (s *Samba) Krb5Conf() ([]byte, error) {
	return os.ReadFile(filepath.Join(s.Dir, "private", "krb5.conf"))
}

// AddShares adds the file server's shares to smb.conf if they are missing.
func (s *Samba) AddShares(shares map[string]string) error {
	b, err := os.ReadFile(s.conf())
	if err != nil {
		return err
	}
	conf := string(b)
	for _, name := range sortedKeys(shares) {
		if strings.Contains(conf, "["+name+"]") {
			continue
		}
		if err := os.MkdirAll(shares[name], 0o770); err != nil {
			return err
		}
		// Samba opens the files as the user, who must be able to traverse
		// the directories above the share.
		if err := traversable(filepath.Dir(shares[name])); err != nil {
			return err
		}
		conf += fmt.Sprintf("\n[%s]\n\tpath = %s\n\tread only = no\n", name, shares[name])
	}
	return os.WriteFile(s.conf(), []byte(conf), 0o644)
}

// SetACL sets an NT ACL (SDDL) on a directory in a share.
func (s *Samba) SetACL(ctx context.Context, path, sddl string) error {
	_, err := s.tool(ctx, "", "ntacl", "set", sddl, path)
	return err
}

// SID gives the SID for an account or a group.
func (s *Samba) SID(ctx context.Context, name string) (string, error) {
	out, err := s.Run(ctx, "", "wbinfo", "--name-to-sid", name)
	if err == nil {
		if f := strings.Fields(string(out)); len(f) > 0 {
			return f[0], nil
		}
	}
	// wbinfo requires samba to run; otherwise read directly from the database.
	out, err = s.Run(ctx, "", "ldbsearch", "-H", s.samLDB(), "(sAMAccountName="+name+")", "objectSid")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "objectSid: "); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("cannot find %s", name)
}

// CreateJoinAccount creates the account that may join computers, and gives it the right
// to create and manage computer accounts in CN=Computers, but nothing else.
// The password is set with an option afterwards: as an argument of its own,
// samba-tool reads a password that begins with a hyphen as an option.
func (s *Samba) CreateJoinAccount(ctx context.Context, password string) error {
	if _, err := s.tool(ctx, "", "user", "create", JoinAccount, "--random-password",
		"--use-username-as-cn", "--description=Joins computers to the domain (EmergencyCompany)"); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		return err
	}
	if _, err := s.tool(ctx, "", "user", "setexpiry", JoinAccount, "--noexpiry"); err != nil {
		return err
	}
	sid, err := s.SID(ctx, JoinAccount)
	if err != nil {
		return err
	}
	// bf967a86-... is the object class computer.
	const computer = "bf967a86-0de6-11d0-a285-00aa003049e2"
	sddl := fmt.Sprintf("(OA;CI;CCDC;%s;;%s)(OA;CIIO;GA;;%s;%s)", computer, sid, computer, sid)
	if _, err := s.tool(ctx, "", "dsacl", "set", "--action=allow", "--objectdn=CN=Computers,"+s.baseDN(), "--sddl="+sddl); err != nil {
		return err
	}
	return s.SetJoinPassword(ctx, password)
}

// SetJoinPassword sets the join account's password.
func (s *Samba) SetJoinPassword(ctx context.Context, password string) error {
	_, err := s.tool(ctx, "", "user", "setpassword", JoinAccount, "--newpassword="+password)
	return err
}

// Do performs a change from the sync.
func (s *Samba) Do(ctx context.Context, op Op) error {
	switch op.Kind {
	case CreateUser:
		args := []string{"user", "create", op.Name, "--random-password", "--use-username-as-cn",
			"--given-name=" + op.User.GivenName, "--surname=" + op.User.Surname}
		if op.User.Mail != "" {
			args = append(args, "--mail-address="+op.User.Mail)
		}
		if _, err := s.tool(ctx, "", args...); err != nil && !strings.Contains(err.Error(), "already exists") {
			return err
		}
		if err := s.modify(ctx, op.Name, "displayName", op.User.DisplayName, false); err != nil {
			return err
		}
		if _, err := s.tool(ctx, "", "user", "setexpiry", op.Name, "--noexpiry"); err != nil {
			return err
		}
		// Passwords are changed in the directory, not in Windows: deny "Change Password"
		// for the user themselves and everyone else.
		const changePassword = "ab721a53-1e2f-11d0-9819-00aa0040529b"
		if _, err := s.tool(ctx, "", "dsacl", "set", "--action=deny", "--objectdn="+s.userDN(op.Name),
			"--sddl=(OD;;CR;"+changePassword+";;PS)(OD;;CR;"+changePassword+";;WD)"); err != nil {
			return err
		}
		_, err := s.tool(ctx, "", "user", "disable", op.Name)
		return err
	case UpdateUser:
		for _, a := range []struct{ attr, v string }{
			{"givenName", op.User.GivenName}, {"sn", op.User.Surname},
			{"displayName", op.User.DisplayName}, {"mail", op.User.Mail},
		} {
			if err := s.modify(ctx, op.Name, a.attr, a.v, false); err != nil {
				return err
			}
		}
		return nil
	case SetPassword:
		_, err := s.tool(ctx, "", "user", "setpassword", op.Name, "--newpassword="+op.Password)
		return err
	case SetNTHash:
		raw, err := hex.DecodeString(op.User.NTHash)
		if err != nil || len(raw) != 16 {
			return fmt.Errorf("invalid NT hash for %s", op.Name)
		}
		return s.modify(ctx, op.Name, "unicodePwd", base64.StdEncoding.EncodeToString(raw), true)
	case DisableUser:
		_, err := s.tool(ctx, "", "user", "disable", op.Name)
		return err
	case EnableUser:
		_, err := s.tool(ctx, "", "user", "enable", op.Name)
		return err
	case DeleteUser:
		_, err := s.tool(ctx, "", "user", "delete", op.Name)
		if err != nil && strings.Contains(err.Error(), "Unable to find") {
			return nil
		}
		return err
	case CreateGroup:
		_, err := s.tool(ctx, "", "group", "add", op.Name)
		if err != nil && strings.Contains(err.Error(), "already exists") {
			return nil
		}
		return err
	case AddMembers:
		_, err := s.tool(ctx, "", "group", "addmembers", op.Name, strings.Join(op.Members, ","))
		return err
	case RemoveMembers:
		_, err := s.tool(ctx, "", "group", "removemembers", op.Name, strings.Join(op.Members, ","))
		return err
	case DeleteGroup:
		_, err := s.tool(ctx, "", "group", "delete", op.Name)
		return err
	}
	return fmt.Errorf("unknown change %q", op.Kind)
}

// modify sets an attribute directly in the database. An empty value removes
// the attribute. hash means that the value is an NT hash (base64) that is written
// past the password check, as Samba itself does when migrating.
func (s *Samba) modify(ctx context.Context, uid, attr, value string, hash bool) error {
	var ldif strings.Builder
	fmt.Fprintf(&ldif, "dn: %s\nchangetype: modify\n", s.userDN(uid))
	switch {
	case hash:
		fmt.Fprintf(&ldif, "replace: %s\n%s:: %s\n", attr, attr, value)
	case value == "":
		fmt.Fprintf(&ldif, "replace: %s\n", attr)
	default:
		fmt.Fprintf(&ldif, "replace: %s\n%s:: %s\n", attr, attr, base64.StdEncoding.EncodeToString([]byte(value)))
	}
	args := []string{"-H", s.samLDB()}
	if hash {
		// DSDB_CONTROL_BYPASS_PASSWORD_HASH_OID
		args = append(args, "--controls=local_oid:1.3.6.1.4.1.7165.4.3.12:0")
	}
	_, err := s.Run(ctx, ldif.String(), "ldbmodify", args...)
	return err
}

// traversable gives everyone the right to traverse dir and the directories above (but
// not list them), up to the root.
func traversable(dir string) error {
	for d := dir; d != "/" && d != "."; d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil {
			return err
		}
		if m := st.Mode().Perm(); m&0o001 == 0 {
			if err := os.Chmod(d, m|0o111); err != nil {
				return err
			}
		}
	}
	return nil
}

// RestoreDir is the directory under /data where a backup is put to be read
// back at the next start (see vardbackup).
const RestoreDir = "aterstall"

// RestoreFile gives the latest Samba backup in dir, or "" if there is
// none.
func RestoreFile(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "samba-backup-*.tar.bz2"))
	if len(files) == 0 {
		return ""
	}
	return files[len(files)-1] // the names sort by time
}

// nextNames gives names to try for the restored domain controller:
// Samba refuses to reuse the name the backup was taken on, so dc1 becomes dc2,
// dc3 and so on.
func nextNames(host string, n int) []string {
	base := strings.TrimRight(host, "0123456789")
	num := 1
	if d := host[len(base):]; d != "" {
		_, _ = fmt.Sscanf(d, "%d", &num)
	}
	var out []string
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("%s%d", base, num+i)
		if len(name) > 15 { // NetBIOS-namn
			name = name[len(name)-15:]
		}
		out = append(out, name)
	}
	return out
}

// Restore reads back an offline backup from samba-tool to Dir and gives
// the domain controller's new name. Dir must not exist.
func (s *Samba) Restore(ctx context.Context, file, host, ip string) (string, error) {
	var last error
	for _, name := range nextNames(host, 5) {
		if err := os.MkdirAll(filepath.Dir(s.Dir), 0o755); err != nil {
			return "", err
		}
		_, err := s.Run(ctx, "", "samba-tool", "domain", "backup", "restore",
			"--backup-file="+file, "--targetdir="+s.Dir, "--newservername="+name, "--host-ip="+ip)
		if err == nil {
			return name, nil
		}
		// A name that already exists in the backup leaves a half directory.
		last = err
		if rerr := os.RemoveAll(s.Dir); rerr != nil {
			return "", rerr
		}
	}
	return "", fmt.Errorf("restore the domain: %w", last)
}
