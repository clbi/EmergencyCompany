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

// JoinAccount är kontot som Windows-datorer ansluts till domänen med.
const JoinAccount = "ec-join"

// Runner kör ett kommando och ger utdata. Utbytbar i tester.
type Runner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

// Samba kör Sambas kommandoradsverktyg mot en domän i Dir.
type Samba struct {
	Dir   string // targetdir för provisioneringen, till exempel /data/samba
	Realm string // AD.EXEMPEL.SE
	Run   Runner
}

func (s *Samba) conf() string   { return filepath.Join(s.Dir, "etc", "smb.conf") }
func (s *Samba) samLDB() string { return filepath.Join(s.Dir, "private", "sam.ldb") }
func (s *Samba) baseDN() string { return BaseDN(s.Realm) }
func (s *Samba) userDN(uid string) string {
	return "CN=" + escapeDN(uid) + ",CN=Users," + s.baseDN()
}

// Provisioned säger om domänen redan är skapad.
func (s *Samba) Provisioned() bool {
	_, err := os.Stat(s.samLDB())
	return err == nil
}

// BaseDN ger domänens bas-DN, till exempel DC=ad,DC=exempel,DC=se.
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

// ProvisionOptions är det som behövs för att skapa domänen.
type ProvisionOptions struct {
	NetBIOS       string
	HostName      string
	IP            string
	DNSForwarder  string
	AdminPassword string
}

// Provision skapar domänen och sätter lösenordsregler som passar synken:
// katalogen bestämmer lösenorden, så AD ska varken kräva komplexitet,
// historik eller byten.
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
		// Bara domänens adress: med värdens nätverk lyssnar katalogen
		// redan på 389 och DNS på 53 på alla andra adresser.
		"--option=interfaces = " + o.IP,
		"--option=bind interfaces only = yes",
	}
	if o.DNSForwarder != "" {
		args = append(args, "--option=dns forwarder = "+o.DNSForwarder)
	}
	if _, err := s.Run(ctx, "", "samba-tool", args...); err != nil {
		return fmt.Errorf("provisionera domänen: %w", err)
	}
	if _, err := s.tool(ctx, "", "domain", "passwordsettings", "set",
		"--complexity=off", "--history-length=0", "--min-pwd-age=0", "--max-pwd-age=0", "--min-pwd-length=8"); err != nil {
		return fmt.Errorf("lösenordsregler: %w", err)
	}
	return nil
}

// Krb5Conf ger den krb5.conf som provisioneringen skrev.
func (s *Samba) Krb5Conf() ([]byte, error) {
	return os.ReadFile(filepath.Join(s.Dir, "private", "krb5.conf"))
}

// AddShares lägger till filserverns utdelningar i smb.conf om de saknas.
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
		// Samba öppnar filerna som användaren, som måste kunna gå igenom
		// katalogerna ovanför utdelningen.
		if err := traversable(filepath.Dir(shares[name])); err != nil {
			return err
		}
		conf += fmt.Sprintf("\n[%s]\n\tpath = %s\n\tread only = no\n", name, shares[name])
	}
	return os.WriteFile(s.conf(), []byte(conf), 0o644)
}

// SetACL sätter en NT-ACL (SDDL) på en katalog i en utdelning.
func (s *Samba) SetACL(ctx context.Context, path, sddl string) error {
	_, err := s.tool(ctx, "", "ntacl", "set", sddl, path)
	return err
}

// SID ger SID för ett konto eller en grupp.
func (s *Samba) SID(ctx context.Context, name string) (string, error) {
	out, err := s.Run(ctx, "", "wbinfo", "--name-to-sid", name)
	if err == nil {
		if f := strings.Fields(string(out)); len(f) > 0 {
			return f[0], nil
		}
	}
	// wbinfo kräver att samba kör; läs annars direkt ur databasen.
	out, err = s.Run(ctx, "", "ldbsearch", "-H", s.samLDB(), "(sAMAccountName="+name+")", "objectSid")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "objectSid: "); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("hittar inte %s", name)
}

// CreateJoinAccount skapar kontot som får ansluta datorer, och ger det rätt
// att skapa och sköta datorkonton i CN=Computers, men inget annat.
func (s *Samba) CreateJoinAccount(ctx context.Context, password string) error {
	if _, err := s.tool(ctx, "", "user", "create", JoinAccount, password,
		"--use-username-as-cn", "--description=Ansluter datorer till domänen (EmergencyCompany)"); err != nil &&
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
	// bf967a86-... är objektklassen computer.
	const computer = "bf967a86-0de6-11d0-a285-00aa003049e2"
	sddl := fmt.Sprintf("(OA;CI;CCDC;%s;;%s)(OA;CIIO;GA;;%s;%s)", computer, sid, computer, sid)
	_, err = s.tool(ctx, "", "dsacl", "set", "--action=allow", "--objectdn=CN=Computers,"+s.baseDN(), "--sddl="+sddl)
	return err
}

// SetJoinPassword sätter anslutningskontots lösenord.
func (s *Samba) SetJoinPassword(ctx context.Context, password string) error {
	_, err := s.tool(ctx, "", "user", "setpassword", JoinAccount, "--newpassword="+password)
	return err
}

// Do utför en ändring från synken.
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
		// Lösenord byts i katalogen, inte i Windows: neka "Change Password"
		// för användaren själv och alla andra.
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
			return fmt.Errorf("ogiltig NT-hash för %s", op.Name)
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
	return fmt.Errorf("okänd ändring %q", op.Kind)
}

// modify sätter ett attribut direkt i databasen. Ett tomt värde tar bort
// attributet. hash betyder att värdet är en NT-hash (base64) som skrivs
// förbi lösenordskontrollen, så som Samba själv gör vid migrering.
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

// traversable ger alla rätt att gå igenom dir och katalogerna ovanför (men
// inte lista dem), upp till roten.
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

// RestoreDir är katalogen under /data där en backup läggs för att läsas
// tillbaka vid nästa start (se vardbackup).
const RestoreDir = "aterstall"

// RestoreFile ger den senaste Samba-backupen i dir, eller "" om det inte
// finns någon.
func RestoreFile(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "samba-backup-*.tar.bz2"))
	if len(files) == 0 {
		return ""
	}
	return files[len(files)-1] // namnen sorteras efter tid
}

// nextNames ger namn att prova för den återställda domänkontrollanten:
// Samba vägrar återanvända namnet som backupen togs på, så dc1 blir dc2,
// dc3 och så vidare.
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

// Restore läser tillbaka en offline-backup från samba-tool till Dir och ger
// domänkontrollantens nya namn. Dir får inte finnas.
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
		// Ett namn som redan finns i backupen lämnar en halv katalog.
		last = err
		if rerr := os.RemoveAll(s.Dir); rerr != nil {
			return "", rerr
		}
	}
	return "", fmt.Errorf("återställ domänen: %w", last)
}
