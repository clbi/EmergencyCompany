package ldap

import (
	"encoding/hex"
	"sort"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NT-hashen är MD4 per definition
)

// NTHash ger NT-hashen (MD4 av lösenordet i UTF-16LE) hexkodad, som Windows
// och Samba använder.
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

// SyncUser är en användare som den lämnas ut till en synkklient.
type SyncUser struct {
	User
	// Password är ett nytt lösenord i klartext, om det satts sedan förra
	// synken. Det lämnas bara ut en gång.
	Password string `json:"password,omitempty"`
}

// SyncData är hela katalogen för en synkklient som Samba AD.
type SyncData struct {
	Users  []SyncUser `json:"users"`
	Groups []Group    `json:"groups"`
}

// Sync ger användare med NT-hash och väntande lösenord, och grupper. De
// väntande lösenorden töms.
func (d *Directory) Sync() SyncData {
	return d.sync(true)
}

// SyncHashes är som Sync men utan klartextlösenord, och de väntande
// lösenorden lämnas kvar åt Samba AD. Filservern behöver bara NT-hashen.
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
