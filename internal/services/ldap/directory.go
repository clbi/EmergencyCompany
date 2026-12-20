package ldap

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// User är en användare i katalogen.
type User struct {
	UID         string `json:"uid"`
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
	DisplayName string `json:"displayName,omitempty"`
	Mail        string `json:"mail,omitempty"`
	UIDNumber   int    `json:"uidNumber"`
	Disabled    bool   `json:"disabled,omitempty"`
	// PasswordHash är en argon2id-hash i PHC-format. Den lämnas aldrig ut av API:t.
	PasswordHash string `json:"passwordHash,omitempty"`
	// NTHash är MD4 av lösenordet i UTF-16LE, hexkodad, för Samba AD (se
	// ADR 0008). Den lämnas bara ut till synkklienter.
	NTHash string `json:"ntHash,omitempty"`
}

// Group är en grupp i katalogen.
type Group struct {
	CN          string   `json:"cn"`
	Description string   `json:"description,omitempty"`
	GIDNumber   int      `json:"gidNumber"`
	Members     []string `json:"members"` // uid
}

// Fel från katalogen.
var (
	ErrNotFound   = errors.New("finns inte")
	ErrBadRequest = errors.New("ogiltig begäran")
)

var (
	uidRE   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	groupRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
)

// Första numren för POSIX-id, långt ovanför systemanvändare.
const (
	firstUIDNumber = 10000
	firstGIDNumber = 20000
	usersGIDNumber = 10000
)

// MinPasswordLength är kortaste tillåtna lösenord.
const MinPasswordLength = 10

// Directory är katalogens data, sparad som JSON.
type Directory struct {
	path string

	mu     sync.RWMutex
	users  map[string]*User
	groups map[string]*Group
	// pending är nya lösenord i klartext som väntar på att hämtas av en
	// synkklient (Samba AD), så att den kan skapa AES-nycklar. De sparas
	// aldrig på disk och lämnas ut en gång.
	pending map[string]string
	// SyncClients är namnen (CN) på klientcertifikat som får hämta synken.
	// Finns det synkklienter sparas nya lösenord tills de hämtats.
	SyncClients []string
}

type stored struct {
	Users  []*User  `json:"users"`
	Groups []*Group `json:"groups"`
}

// OpenDirectory läser katalogen från path, eller skapar en tom.
func OpenDirectory(path string) (*Directory, error) {
	d := &Directory{path: path, users: map[string]*User{}, groups: map[string]*Group{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("läs katalogen: %w", err)
	}
	for _, u := range s.Users {
		d.users[u.UID] = u
	}
	for _, g := range s.Groups {
		d.groups[g.CN] = g
	}
	return d, nil
}

func (d *Directory) saveLocked() error {
	s := stored{}
	for _, u := range d.users {
		s.Users = append(s.Users, u)
	}
	for _, g := range d.groups {
		s.Groups = append(s.Groups, g)
	}
	sort.Slice(s.Users, func(i, j int) bool { return s.Users[i].UID < s.Users[j].UID })
	sort.Slice(s.Groups, func(i, j int) bool { return s.Groups[i].CN < s.Groups[j].CN })
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}

// Users returnerar alla användare utan lösenordshashar.
func (d *Directory) Users() []User {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]User, 0, len(d.users))
	for _, u := range d.users {
		c := *u
		c.PasswordHash, c.NTHash = "", ""
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out
}

// User returnerar en användare utan lösenordshash.
func (d *Directory) User(uid string) (User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	u, ok := d.users[uid]
	if !ok {
		return User{}, ErrNotFound
	}
	c := *u
	c.PasswordHash, c.NTHash = "", ""
	return c, nil
}

// PutUser skapar eller uppdaterar en användare. Lösenord och UID-nummer
// behålls vid uppdatering.
func (d *Directory) PutUser(u User) (User, error) {
	u.UID = strings.ToLower(strings.TrimSpace(u.UID))
	if !uidRE.MatchString(u.UID) {
		return User{}, fmt.Errorf("%w: användarnamnet får bara innehålla a–z, 0–9, punkt, bindestreck och understreck och måste börja med en bokstav", ErrBadRequest)
	}
	u.GivenName, u.Surname = strings.TrimSpace(u.GivenName), strings.TrimSpace(u.Surname)
	if u.GivenName == "" || u.Surname == "" {
		return User{}, fmt.Errorf("%w: förnamn och efternamn krävs", ErrBadRequest)
	}
	if u.DisplayName == "" {
		u.DisplayName = u.GivenName + " " + u.Surname
	}
	u.Mail = strings.TrimSpace(u.Mail)
	if u.Mail != "" && !strings.Contains(u.Mail, "@") {
		return User{}, fmt.Errorf("%w: ogiltig e-postadress %q", ErrBadRequest, u.Mail)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if old, ok := d.users[u.UID]; ok {
		u.UIDNumber = old.UIDNumber
		u.PasswordHash, u.NTHash = old.PasswordHash, old.NTHash
	} else {
		u.UIDNumber = d.nextLocked(firstUIDNumber, func() []int {
			var n []int
			for _, x := range d.users {
				n = append(n, x.UIDNumber)
			}
			return n
		})
		u.PasswordHash, u.NTHash = "", ""
	}
	d.users[u.UID] = &u
	if err := d.saveLocked(); err != nil {
		return User{}, err
	}
	c := u
	c.PasswordHash, c.NTHash = "", ""
	return c, nil
}

func (d *Directory) nextLocked(first int, used func() []int) int {
	n := first
	for _, x := range used() {
		if x >= n {
			n = x + 1
		}
	}
	return n
}

// DeleteUser tar bort en användare och dess gruppmedlemskap.
func (d *Directory) DeleteUser(uid string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.users[uid]; !ok {
		return ErrNotFound
	}
	delete(d.users, uid)
	delete(d.pending, uid)
	for _, g := range d.groups {
		g.Members = remove(g.Members, uid)
	}
	return d.saveLocked()
}

// SetPassword sätter en användares lösenord.
func (d *Directory) SetPassword(uid, password string) error {
	if len([]rune(password)) < MinPasswordLength {
		return fmt.Errorf("%w: lösenordet måste ha minst %d tecken", ErrBadRequest, MinPasswordLength)
	}
	h, err := HashPassword(password)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	u, ok := d.users[uid]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = h
	u.NTHash = NTHash(password)
	if len(d.SyncClients) > 0 {
		if d.pending == nil {
			d.pending = map[string]string{}
		}
		d.pending[uid] = password
	}
	return d.saveLocked()
}

// Authenticate kontrollerar ett lösenord. Avstängda användare och användare
// utan lösenord kan inte logga in.
func (d *Directory) Authenticate(uid, password string) bool {
	d.mu.RLock()
	u, ok := d.users[uid]
	var hash string
	if ok && !u.Disabled {
		hash = u.PasswordHash
	}
	d.mu.RUnlock()
	if hash == "" {
		// Jämför ändå, så att svarstiden inte avslöjar om användaren finns.
		_, _ = VerifyPassword(dummyHash, password)
		return false
	}
	okPw, _ := VerifyPassword(hash, password)
	return okPw
}

// Groups returnerar alla grupper.
func (d *Directory) Groups() []Group {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Group, 0, len(d.groups))
	for _, g := range d.groups {
		c := *g
		c.Members = append([]string(nil), g.Members...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CN < out[j].CN })
	return out
}

// PutGroup skapar eller uppdaterar en grupp. Alla medlemmar måste finnas.
func (d *Directory) PutGroup(g Group) (Group, error) {
	g.CN = strings.ToLower(strings.TrimSpace(g.CN))
	if !groupRE.MatchString(g.CN) {
		return Group{}, fmt.Errorf("%w: ogiltigt gruppnamn %q", ErrBadRequest, g.CN)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	seen := map[string]bool{}
	var members []string
	for _, m := range g.Members {
		m = strings.ToLower(strings.TrimSpace(m))
		if _, ok := d.users[m]; !ok {
			return Group{}, fmt.Errorf("%w: användaren %q finns inte", ErrBadRequest, m)
		}
		if !seen[m] {
			seen[m] = true
			members = append(members, m)
		}
	}
	sort.Strings(members)
	g.Members = members
	if old, ok := d.groups[g.CN]; ok {
		g.GIDNumber = old.GIDNumber
	} else {
		g.GIDNumber = d.nextLocked(firstGIDNumber, func() []int {
			var n []int
			for _, x := range d.groups {
				n = append(n, x.GIDNumber)
			}
			return n
		})
	}
	d.groups[g.CN] = &g
	if err := d.saveLocked(); err != nil {
		return Group{}, err
	}
	return g, nil
}

// DeleteGroup tar bort en grupp.
func (d *Directory) DeleteGroup(cn string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.groups[cn]; !ok {
		return ErrNotFound
	}
	delete(d.groups, cn)
	return d.saveLocked()
}

// groupsOf returnerar namnen på grupperna en användare är med i.
func (d *Directory) groupsOfLocked(uid string) []string {
	var out []string
	for _, g := range d.groups {
		for _, m := range g.Members {
			if m == uid {
				out = append(out, g.CN)
			}
		}
	}
	sort.Strings(out)
	return out
}

func remove(xs []string, x string) []string {
	out := xs[:0]
	for _, y := range xs {
		if y != x {
			out = append(out, y)
		}
	}
	return out
}

// Argon2id-parametrar (OWASP:s rekommendation). Kan sänkas i tester.
var argonParams = struct {
	Memory  uint32
	Time    uint32
	Threads uint8
}{Memory: 19 * 1024, Time: 2, Threads: 1}

var dummyHash, _ = HashPassword("ingen-användare-har-detta-lösenord")

// HashPassword hashar ett lösenord med argon2id i PHC-format.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	p := argonParams
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword kontrollerar ett lösenord mot en hash i PHC-format.
func VerifyPassword(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("okänt hashformat")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := enc.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
