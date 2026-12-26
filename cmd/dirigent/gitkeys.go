package main

// The access keys that administrators use as a password in git (ADR 0045). git
// cannot sign in with a passkey. A key can fetch the environment repo and push
// branches, but not merge: that takes a sign-in to the GUI.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/githttp"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

const (
	gitKeysFile = "git-keys.json"
	// gitKeyPrefix makes a key easy to recognise, for example if it leaks.
	gitKeyPrefix = "ecgit_"
	gitKeyDays   = 90
	// maxGitKeys is how many keys one person may have.
	maxGitKeys = 20
)

// gitKey is a key. The key itself is only shown when it is created.
type gitKey struct {
	ID   string `json:"id"`
	User string `json:"user"`
	// Number is the account's uidNumber, so that a key does not go on to
	// another person who gets the same username (ADR 0043).
	Number  int       `json:"number"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Used    time.Time `json:"used,omitzero"`
}

type gitKeys struct {
	path string
	now  func() time.Time
	mu   sync.Mutex
	list []gitKey
}

func openGitKeys(stateDir string) (*gitKeys, error) {
	k := &gitKeys{path: filepath.Join(stateDir, gitKeysFile), now: time.Now}
	b, err := os.ReadFile(k.path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	return k, json.Unmarshal(b, &k.list)
}

// save writes the list; mu is held.
func (k *gitKeys) save() error { return replaceSecretJSON(k.path, k.list) }

// replaceSecretJSON writes v so that the old file stays whole if it fails.
func replaceSecretJSON(path string, v any) error {
	if err := writeSecretJSON(path+".tmp", v); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func hashGitKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

func (k *gitKeys) create(u ldap.User, name string) (string, gitKey, error) {
	b := make([]byte, 40)
	if _, err := rand.Read(b); err != nil {
		return "", gitKey{}, err
	}
	key := gitKeyPrefix + base64.RawURLEncoding.EncodeToString(b[8:])
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	list := slices.DeleteFunc(slices.Clone(k.list), func(x gitKey) bool { return now.After(x.Expires) })
	n := 0
	for _, x := range list {
		if x.User == u.UID {
			n++
		}
	}
	if n >= maxGitKeys {
		return "", gitKey{}, fmt.Errorf("you already have %d keys; remove one first", n)
	}
	x := gitKey{ID: hex.EncodeToString(b[:8]), User: u.UID, Number: u.UIDNumber, Name: name, Hash: hashGitKey(key),
		Created: now, Expires: now.AddDate(0, 0, gitKeyDays)}
	old := k.list
	k.list = append(list, x)
	if err := k.save(); err != nil {
		k.list = old
		return "", gitKey{}, err
	}
	x.Hash = ""
	return key, x, nil
}

// all are the keys that still work, without their hashes.
func (k *gitKeys) all() []gitKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []gitKey{}
	for _, x := range k.list {
		if k.now().Before(x.Expires) {
			x.Hash = ""
			out = append(out, x)
		}
	}
	return out
}

func (k *gitKeys) remove(id string) (gitKey, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	i := slices.IndexFunc(k.list, func(x gitKey) bool { return x.ID == id })
	if i < 0 {
		return gitKey{}, false, nil
	}
	x, old := k.list[i], k.list
	k.list = slices.Delete(slices.Clone(k.list), i, i+1)
	if err := k.save(); err != nil {
		k.list = old
		return gitKey{}, false, err
	}
	return x, true, nil
}

// find gives the key's entry, if it has not expired.
func (k *gitKeys) find(key string) (gitKey, bool) {
	if !strings.HasPrefix(key, gitKeyPrefix) {
		return gitKey{}, false
	}
	h := hashGitKey(key)
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, x := range k.list {
		if x.Hash == h && k.now().Before(x.Expires) {
			return x, true
		}
	}
	return gitKey{}, false
}

// used remembers when the key was last used, to the hour.
func (k *gitKeys) used(id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.list {
		if k.list[i].ID == id && k.now().Sub(k.list[i].Used) > time.Hour {
			k.list[i].Used = k.now()
			_ = k.save()
		}
	}
}

var errNotAdmin = errors.New("the account is not in the group " + conductor.AdminGroup)

// administrator gives the account uid, if it is in the administrators' group
// and not disabled.
func (env *Env) administrator(ctx context.Context, uid string) (ldap.User, error) {
	d, err := env.Directory.Directory()
	if err != nil {
		return ldap.User{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, directoryTimeout)
	defer cancel()
	groups, err := d.Groups(ctx)
	if err != nil {
		return ldap.User{}, err
	}
	if !slices.ContainsFunc(groups, func(g ldap.Group) bool { return g.CN == conductor.AdminGroup && slices.Contains(g.Members, uid) }) {
		return ldap.User{}, errNotAdmin
	}
	users, err := d.Users(ctx)
	if err != nil {
		return ldap.User{}, err
	}
	for _, u := range users {
		if u.UID == uid && !u.Disabled {
			return u, nil
		}
	}
	return ldap.User{}, errNotAdmin
}

// authorizeGit checks a key. The account is looked up every time, so that
// someone who is no longer an administrator is out at once.
func (m *envStore) authorizeGit(ctx context.Context, password string) (string, error) {
	x, ok := m.keys.find(password)
	if !ok {
		return "", githttp.ErrDenied
	}
	u, err := m.env.administrator(ctx, x.User)
	if errors.Is(err, errNotAdmin) || err == nil && u.UIDNumber != x.Number {
		return "", githttp.ErrDenied
	}
	if err != nil {
		return "", err
	}
	m.keys.used(x.ID)
	return x.User, nil
}
