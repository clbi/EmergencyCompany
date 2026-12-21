package ldap

import (
	"encoding/hex"
	"sort"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // the NT hash is MD4 by definition
)

// NTHash gives the NT hash (MD4 of the password in UTF-16LE) hex-encoded, as Windows
// and Samba use.
func NTHash(password string) string {
	u := utf16.Encode([]rune(password))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	h := md4.New()
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// SyncUser is a user as it is handed out to a sync client.
type SyncUser struct {
	User
	// Password is a new password in plain text, if it has been set since the previous
	// sync. It is only handed out once.
	Password string `json:"password,omitempty"`
}

// SyncData is the whole directory for a sync client like Samba AD.
type SyncData struct {
	Users  []SyncUser `json:"users"`
	Groups []Group    `json:"groups"`
}

// Sync gives users with NT hash and pending passwords, and groups. The
// pending passwords are emptied.
func (d *Directory) Sync() SyncData {
	return d.sync(true)
}

// SyncHashes is like Sync but without plain-text passwords, and the pending
// passwords are left for Samba AD. The file server only needs the NT hash.
func (d *Directory) SyncHashes() SyncData {
	return d.sync(false)
}

func (d *Directory) sync(passwords bool) SyncData {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := SyncData{Users: make([]SyncUser, 0, len(d.users)), Groups: make([]Group, 0, len(d.groups))}
	for _, u := range d.users {
		c := *u
		c.PasswordHash = ""
		su := SyncUser{User: c}
		if passwords {
			su.Password = d.pending[u.UID]
		}
		out.Users = append(out.Users, su)
	}
	if passwords {
		d.pending = nil
	}
	for _, g := range d.groups {
		c := *g
		c.Members = append([]string(nil), g.Members...)
		out.Groups = append(out.Groups, c)
	}
	sort.Slice(out.Users, func(i, j int) bool { return out.Users[i].UID < out.Users[j].UID })
	sort.Slice(out.Groups, func(i, j int) bool { return out.Groups[i].CN < out.Groups[j].CN })
	return out
}
