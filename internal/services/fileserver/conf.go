package fileserver

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// Accounts and groups in the container. The directory's users have uidNumber from
// 10000 and groups gidNumber from 20000. All users have the group
// personal (10000) as primary group, as in the directory.
const (
	firstID       = 10000
	lastID        = 59999
	staffGroup    = "personal"
	staffGID      = 10000
	sharesDirName = "utdelningar"
)

// reserved are names that cannot become the groups' shares.
var reserved = map[string]bool{
	"gemensam": true, "hem": true, staffGroup: true,
	"global": true, "homes": true, "printers": true, "print$": true, "ipc$": true,
}

// Layout is where the file server puts its files.
type Layout struct {
	// Data is the persistent directory (/data).
	Data string
	// Etc is the directory with passwd and group (/etc in the container).
	Etc string
}

func (l Layout) samba() string     { return filepath.Join(l.Data, "samba") }
func (l Layout) shares() string    { return filepath.Join(l.Data, sharesDirName) }
func (l Layout) conf() string      { return filepath.Join(l.samba(), "smb.conf") }
func (l Layout) smbpasswd() string { return filepath.Join(l.samba(), "smbpasswd") }

// home is a user's home directory. The account's number is in the name, because
// a username can be given to somebody else but the number cannot (ADR 0043).
func (l Layout) home(u ldap.User) string {
	return filepath.Join(l.shares(), "hem", fmt.Sprintf("%s-%d", u.UID, u.UIDNumber))
}

// Share is a share for a group in the directory.
type Share struct {
	Name string
	GID  int
}

// Want is what the file server should have after a sync.
type Want struct {
	Users  []ldap.SyncUser
	Groups []ldap.Group
	Shares []Share
	// Skipped are names that could not be used, with the reason, for the log.
	Skipped map[string]string
}

// plan works out users, groups and shares from the directory.
// system are the names that already exist in the container's passwd and group.
func plan(data ldap.SyncData, system map[string]bool) Want {
	w := Want{Skipped: map[string]string{}}
	users := map[string]bool{}
	for _, u := range data.Users {
		switch {
		case system[u.UID]:
			w.Skipped[u.UID] = "the name already exists in the system"
		case u.UIDNumber < firstID || u.UIDNumber > lastID:
			w.Skipped[u.UID] = fmt.Sprintf("uidNumber %d is outside %d–%d", u.UIDNumber, firstID, lastID)
		default:
			users[u.UID] = true
			w.Users = append(w.Users, u)
		}
	}
	for _, g := range data.Groups {
		switch {
		case reserved[g.CN] || system[g.CN]:
			w.Skipped[g.CN] = "the name is reserved"
		case g.GIDNumber <= staffGID || g.GIDNumber > lastID:
			w.Skipped[g.CN] = fmt.Sprintf("gidNumber %d is outside %d–%d", g.GIDNumber, staffGID+1, lastID)
		default:
			c := g
			c.Members = nil
			for _, m := range g.Members {
				if users[m] {
					c.Members = append(c.Members, m)
				}
			}
			w.Groups = append(w.Groups, c)
			w.Shares = append(w.Shares, Share{Name: g.CN, GID: g.GIDNumber})
		}
	}
	sort.Slice(w.Users, func(i, j int) bool { return w.Users[i].UID < w.Users[j].UID })
	sort.Slice(w.Groups, func(i, j int) bool { return w.Groups[i].CN < w.Groups[j].CN })
	sort.Slice(w.Shares, func(i, j int) bool { return w.Shares[i].Name < w.Shares[j].Name })
	return w
}

// systemEntries gives the lines in a passwd or group file that are not
// the directory's (id outside 10000–59999), and their names.
func systemEntries(file []byte) ([]string, map[string]bool) {
	var lines []string
	names := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(file))
	for sc.Scan() {
		line := sc.Text()
		f := strings.Split(line, ":")
		if len(f) < 3 {
			if strings.TrimSpace(line) != "" {
				lines = append(lines, line)
			}
			continue
		}
		if id, err := strconv.Atoi(f[2]); err == nil && id >= firstID && id <= lastID {
			continue
		}
		lines = append(lines, line)
		names[f[0]] = true
	}
	return lines, names
}

// passwdFile gives the container's /etc/passwd: the system's accounts and the directory's.
func passwdFile(system []string, w Want, l Layout) []byte {
	var b bytes.Buffer
	for _, line := range system {
		b.WriteString(line + "\n")
	}
	for _, u := range w.Users {
		gecos := strings.NewReplacer(":", " ", "\n", " ", ",", " ").Replace(displayName(u.User))
		fmt.Fprintf(&b, "%s:x:%d:%d:%s:%s:/usr/sbin/nologin\n", u.UID, u.UIDNumber, staffGID, gecos, l.home(u.User))
	}
	return b.Bytes()
}

// groupFile gives the container's /etc/group: the system's groups, personal and
// the directory's groups with members.
func groupFile(system []string, w Want) []byte {
	var b bytes.Buffer
	for _, line := range system {
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "%s:x:%d:\n", staffGroup, staffGID)
	for _, g := range w.Groups {
		fmt.Fprintf(&b, "%s:x:%d:%s\n", g.CN, g.GIDNumber, strings.Join(g.Members, ","))
	}
	return b.Bytes()
}

// smbpasswdFile gives Samba's password file with the NT hashes from the directory.
// Users without an NT hash (the password was set before the directory saved it)
// cannot sign in and are listed in missing. Disabled users get the flag D.
// The passwords never expire in Samba; that is controlled by the directory.
func smbpasswdFile(w Want, now time.Time) (file []byte, missing []string) {
	var b bytes.Buffer
	for _, u := range w.Users {
		if len(u.NTHash) != 32 {
			missing = append(missing, u.UID)
			continue
		}
		flags := "UX"
		if u.Disabled {
			flags += "D"
		}
		fmt.Fprintf(&b, "%s:%d:%s:%s:[%-11s]:LCT-%08X:\n", u.UID, u.UIDNumber,
			strings.Repeat("X", 32), strings.ToUpper(u.NTHash), flags, now.Unix())
	}
	return b.Bytes(), missing
}

func displayName(u ldap.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return strings.TrimSpace(u.GivenName + " " + u.Surname)
}

// smbConf gives Samba's configuration: a standalone server (no
// domain member) that only listens on its own address, with the shares
// gemensam, hem and one per group (ADR 0013).
func smbConf(cfg Config, l Layout, shares []Share) []byte {
	var b bytes.Buffer
	s := l.samba()
	fmt.Fprintf(&b, `# Written by ec-svc filserver, changes are overwritten.
[global]
server role = standalone server
workgroup = %s
server string = %s
netbios name = %s
passdb backend = smbpasswd:%s
private dir = %s/private
lock directory = %s/lock
state directory = %s/state
cache directory = %s/cache
pid directory = %s/run
ncalrpc dir = %s/run/ncalrpc
interfaces = %s 127.0.0.1
bind interfaces only = yes
smb ports = 445
disable netbios = yes
load printers = no
printing = bsd
printcap name = /dev/null
disable spoolss = yes
map to guest = never
restrict anonymous = 2
server min protocol = SMB3
server smb encrypt = desired
server signing = mandatory
unix extensions = no
log level = 1 auth_json_audit:3
full_audit:prefix = %%u|%%I|%%S
full_audit:success = connect mkdirat renameat unlinkat
full_audit:failure = connect
full_audit:syslog = false
vfs objects = full_audit
create mask = 0660
directory mask = 2770
`, cfg.Workgroup, "Filserver", cfg.NetBIOSName, l.smbpasswd(), s, s, s, s, s, s, cfg.IP)

	fmt.Fprintf(&b, `
[gemensam]
comment = Shared files for everyone
path = %s
valid users = @%s
force group = %s
read only = no
`, filepath.Join(l.shares(), "gemensam"), staffGroup, staffGroup)

	// %H is the home directory in passwd, which passwdFile writes.
	b.WriteString(`
[hem]
comment = Egna filer
path = %H
valid users = %U
read only = no
create mask = 0600
directory mask = 0700
`)

	for _, sh := range shares {
		fmt.Fprintf(&b, `
[%s]
comment = Files for the group %s
path = %s
valid users = @%s
force group = %s
read only = no
`, sh.Name, sh.Name, filepath.Join(l.shares(), sh.Name), sh.Name, sh.Name)
	}
	return b.Bytes()
}
