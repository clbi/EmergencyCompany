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
	"unicode"

	"golang.org/x/crypto/argon2"
)

// User is a user in the directory.
type User struct {
	UID         string `json:"uid"`
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
	DisplayName string `json:"displayName,omitempty"`
	Mail        string `json:"mail,omitempty"`
	// Phone and Title (the person's role) are shown in the intranet's contact list.
	Phone     string `json:"phone,omitempty"`
	Title     string `json:"title,omitempty"`
	UIDNumber int    `json:"uidNumber"`
	Disabled  bool   `json:"disabled,omitempty"`
	// PasswordHash is an argon2id hash in PHC format. It is never handed out by the API.
	PasswordHash string `json:"passwordHash,omitempty"`
	// NTHash is MD4 of the password in UTF-16LE, hex-encoded, for Samba AD (see
	// ADR 0008). It is only handed out to sync clients.
	NTHash string `json:"ntHash,omitempty"`
}

// Group is a group in the directory.
type Group struct {
	CN          string   `json:"cn"`
	Description string   `json:"description,omitempty"`
	GIDNumber   int      `json:"gidNumber"`
	Members     []string `json:"members"` // uid
}

// Errors from the directory.
var (
	ErrNotFound   = errors.New("does not exist")
	ErrBadRequest = errors.New("invalid request")
)

var (
	uidRE   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	groupRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	// phoneRE is lenient, since numbers come from the old environment and can
	// have an extension or a word: one line with at least one digit.
	phoneRE = regexp.MustCompile(`^[^\x00-\x1f]{0,40}[0-9][^\x00-\x1f]{0,40}$`)
)

// First numbers for POSIX ids, far above system users.
const (
	firstUIDNumber = 10000
	firstGIDNumber = 20000
	usersGIDNumber = 10000
)

// maxTitle is the longest role, as in Active Directory.
const maxTitle = 128

// MinPasswordLength is the shortest allowed password.
const MinPasswordLength = 10

// Directory is the directory's data, saved as JSON.
type Directory struct {
	path string

	mu     sync.RWMutex
	users  map[string]*User
	groups map[string]*Group
	// nextUID and nextGID are the next account's and group's numbers. They only
	// go up: a number is never used again, because other services recognise an
	// account by it when someone gets an earlier user's username.
	nextUID, nextGID int
	// pending are new passwords in plain text waiting to be fetched by a
	// sync client (Samba AD), so that it can create AES keys. They are never
	// saved on disk and are handed out once.
	pending map[string]string
	// SyncClients are the names (CN) of client certificates that may fetch the sync.
	// If there are sync clients, new passwords are kept until they have been fetched.
	SyncClients []string
}

type stored struct {
	Users         []*User  `json:"users"`
	Groups        []*Group `json:"groups"`
	NextUIDNumber int      `json:"nextUidNumber"`
	NextGIDNumber int      `json:"nextGidNumber"`
}

// OpenDirectory reads the directory from path, or creates an empty one.
func OpenDirectory(path string) (*Directory, error) {
	d := &Directory{path: path, users: map[string]*User{}, groups: map[string]*Group{}, nextUID: firstUIDNumber, nextGID: firstGIDNumber}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("read the directory: %w", err)
	}
	d.nextUID, d.nextGID = max(d.nextUID, s.NextUIDNumber), max(d.nextGID, s.NextGIDNumber)
	for _, u := range s.Users {
		d.users[u.UID] = u
		d.nextUID = max(d.nextUID, u.UIDNumber+1)
	}
	for _, g := range s.Groups {
		d.groups[g.CN] = g
		d.nextGID = max(d.nextGID, g.GIDNumber+1)
	}
	return d, nil
}

func (d *Directory) saveLocked() error {
	s := stored{NextUIDNumber: d.nextUID, NextGIDNumber: d.nextGID}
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

// Users returns all users without password hashes.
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

// User returns a user without password hash.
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

// PutUser creates or updates a user. Password and UID number
// are kept on update.
func (d *Directory) PutUser(u User) (User, error) {
	u.UID = strings.ToLower(strings.TrimSpace(u.UID))
	if !uidRE.MatchString(u.UID) {
		return User{}, fmt.Errorf("%w: the user name may only contain a–z, 0–9, dot, hyphen and underscore and must start with a letter", ErrBadRequest)
	}
	u.GivenName, u.Surname = strings.TrimSpace(u.GivenName), strings.TrimSpace(u.Surname)
	if u.GivenName == "" || u.Surname == "" {
		return User{}, fmt.Errorf("%w: first name and last name are required", ErrBadRequest)
	}
	if u.DisplayName == "" {
		u.DisplayName = u.GivenName + " " + u.Surname
	}
	u.Mail = strings.TrimSpace(u.Mail)
	if u.Mail != "" && !strings.Contains(u.Mail, "@") {
		return User{}, fmt.Errorf("%w: invalid email address %q", ErrBadRequest, u.Mail)
	}
	u.Phone, u.Title = strings.TrimSpace(u.Phone), strings.TrimSpace(u.Title)
	if u.Phone != "" && !phoneRE.MatchString(u.Phone) {
		return User{}, fmt.Errorf("%w: invalid phone number %q", ErrBadRequest, u.Phone)
	}
	if len([]rune(u.Title)) > maxTitle || strings.ContainsFunc(u.Title, unicode.IsControl) {
		return User{}, fmt.Errorf("%w: the role must be one line of at most %d characters", ErrBadRequest, maxTitle)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if old, ok := d.users[u.UID]; ok {
		u.UIDNumber = old.UIDNumber
		u.PasswordHash, u.NTHash = old.PasswordHash, old.NTHash
	} else {
		u.UIDNumber = d.nextUID
		d.nextUID++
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

// DeleteUser removes a user and their group memberships.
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

// SetPassword sets a user's password.
func (d *Directory) SetPassword(uid, password string) error {
	if len([]rune(password)) < MinPasswordLength {
		return fmt.Errorf("%w: the password must have at least %d characters", ErrBadRequest, MinPasswordLength)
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

// Authenticate checks a password. Disabled users and users
// without a password cannot sign in.
func (d *Directory) Authenticate(uid, password string) bool {
	d.mu.RLock()
	u, ok := d.users[uid]
	var hash string
	if ok && !u.Disabled {
		hash = u.PasswordHash
	}
	d.mu.RUnlock()
	if hash == "" {
		// Compare anyway, so that the response time does not reveal whether the user exists.
		_, _ = VerifyPassword(dummyHash, password)
		return false
	}
	okPw, _ := VerifyPassword(hash, password)
	return okPw
}

// Groups returns all groups.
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

// PutGroup creates or updates a group. All members must exist.
func (d *Directory) PutGroup(g Group) (Group, error) {
	g.CN = strings.ToLower(strings.TrimSpace(g.CN))
	if !groupRE.MatchString(g.CN) {
		return Group{}, fmt.Errorf("%w: invalid group name %q", ErrBadRequest, g.CN)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	seen := map[string]bool{}
	var members []string
	for _, m := range g.Members {
		m = strings.ToLower(strings.TrimSpace(m))
		if _, ok := d.users[m]; !ok {
			return Group{}, fmt.Errorf("%w: the user %q does not exist", ErrBadRequest, m)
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
		g.GIDNumber = d.nextGID
		d.nextGID++
	}
	d.groups[g.CN] = &g
	if err := d.saveLocked(); err != nil {
		return Group{}, err
	}
	return g, nil
}

// DeleteGroup removes a group.
func (d *Directory) DeleteGroup(cn string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.groups[cn]; !ok {
		return ErrNotFound
	}
	delete(d.groups, cn)
	return d.saveLocked()
}

// groupsOf returns the names of the groups a user is in.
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

// Argon2id parameters (OWASP's recommendation). Can be lowered in tests.
var argonParams = struct {
	Memory  uint32
	Time    uint32
	Threads uint8
}{Memory: 19 * 1024, Time: 2, Threads: 1}

var dummyHash, _ = HashPassword("no-user-has-this-password")

// HashPassword hashes a password with argon2id in PHC format.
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

// VerifyPassword checks a password against a hash in PHC format.
func VerifyPassword(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unknown hash format")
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
