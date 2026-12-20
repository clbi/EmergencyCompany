package filserver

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

// Konton och grupper i containern. Katalogens användare har uidNumber från
// 10000 och grupper gidNumber från 20000. Alla användare har gruppen
// personal (10000) som primär grupp, som i katalogen.
const (
	firstID       = 10000
	lastID        = 59999
	staffGroup    = "personal"
	staffGID      = 10000
	sharesDirName = "utdelningar"
)

// reserved är namn som inte kan bli gruppernas utdelningar.
var reserved = map[string]bool{
	"gemensam": true, "hem": true, staffGroup: true,
	"global": true, "homes": true, "printers": true, "print$": true, "ipc$": true,
}

// Layout är var filservern lägger sina filer.
type Layout struct {
	// Data är den beständiga katalogen (/data).
	Data string
	// Etc är katalogen med passwd och group (/etc i containern).
	Etc string
}

func (l Layout) samba() string     { return filepath.Join(l.Data, "samba") }
func (l Layout) shares() string    { return filepath.Join(l.Data, sharesDirName) }
func (l Layout) conf() string      { return filepath.Join(l.samba(), "smb.conf") }
func (l Layout) smbpasswd() string { return filepath.Join(l.samba(), "smbpasswd") }
func (l Layout) home(uid string) string {
	return filepath.Join(l.shares(), "hem", uid)
}

// Share är en utdelning för en grupp i katalogen.
type Share struct {
	Name string
	GID  int
}

// Want är det filservern ska ha efter en synk.
type Want struct {
	Users  []ldap.SyncUser
	Groups []ldap.Group
	Shares []Share
	// Skipped är namn som inte kunde användas, med orsak, för loggen.
	Skipped map[string]string
}

// plan räknar fram användare, grupper och utdelningar från katalogen.
// system är namnen som redan finns i containerns passwd och group.
func plan(data ldap.SyncData, system map[string]bool) Want {
	w := Want{Skipped: map[string]string{}}
	users := map[string]bool{}
	for _, u := range data.Users {
		switch {
		case system[u.UID]:
			w.Skipped[u.UID] = "namnet finns redan i systemet"
		case u.UIDNumber < firstID || u.UIDNumber > lastID:
			w.Skipped[u.UID] = fmt.Sprintf("uidNumber %d ligger utanför %d–%d", u.UIDNumber, firstID, lastID)
		default:
			users[u.UID] = true
			w.Users = append(w.Users, u)
		}
	}
	for _, g := range data.Groups {
		switch {
		case reserved[g.CN] || system[g.CN]:
			w.Skipped[g.CN] = "namnet är reserverat"
		case g.GIDNumber <= staffGID || g.GIDNumber > lastID:
			w.Skipped[g.CN] = fmt.Sprintf("gidNumber %d ligger utanför %d–%d", g.GIDNumber, staffGID+1, lastID)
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

// systemEntries ger raderna i en passwd- eller group-fil som inte är
// katalogens (id utanför 10000–59999), och deras namn.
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

// passwdFile ger containerns /etc/passwd: systemets konton och katalogens.
func passwdFile(system []string, w Want, l Layout) []byte {
	var b bytes.Buffer
	for _, line := range system {
		b.WriteString(line + "\n")
	}
	for _, u := range w.Users {
		gecos := strings.NewReplacer(":", " ", "\n", " ", ",", " ").Replace(displayName(u.User))
		fmt.Fprintf(&b, "%s:x:%d:%d:%s:%s:/usr/sbin/nologin\n", u.UID, u.UIDNumber, staffGID, gecos, l.home(u.UID))
	}
	return b.Bytes()
}

// groupFile ger containerns /etc/group: systemets grupper, personal och
// katalogens grupper med medlemmar.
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

// smbpasswdFile ger Sambas lösenordsfil med NT-hasharna från katalogen.
// Användare utan NT-hash (lösenordet sattes innan katalogen sparade den)
// kan inte logga in och listas i missing. Avstängda användare får flaggan D.
// Lösenorden går aldrig ut i Samba; det styrs av katalogen.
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

// smbConf ger Sambas konfiguration: en fristående server (ingen
// domänmedlem) som bara lyssnar på sin egen adress, med utdelningarna
// gemensam, hem och en per grupp (ADR 0013).
func smbConf(cfg Config, l Layout, shares []Share) []byte {
	var b bytes.Buffer
	s := l.samba()
	fmt.Fprintf(&b, `# Skriven av ec-svc filserver, ändringar skrivs över.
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
comment = Gemensamma filer för alla
path = %s
valid users = @%s
force group = %s
read only = no
`, filepath.Join(l.shares(), "gemensam"), staffGroup, staffGroup)

	fmt.Fprintf(&b, `
[hem]
comment = Egna filer
path = %s/%%U
valid users = %%U
read only = no
create mask = 0600
directory mask = 0700
`, filepath.Join(l.shares(), "hem"))

	for _, sh := range shares {
		fmt.Fprintf(&b, `
[%s]
comment = Filer för gruppen %s
path = %s
valid users = @%s
force group = %s
read only = no
`, sh.Name, sh.Name, filepath.Join(l.shares(), sh.Name), sh.Name, sh.Name)
	}
	return b.Bytes()
}
