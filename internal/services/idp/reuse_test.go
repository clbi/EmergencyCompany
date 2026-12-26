package idp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/go-webauthn/webauthn/webauthn"
)

// authenticator is a device with one passkey.
type authenticator struct {
	key *ecdsa.PrivateKey
	id  []byte
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{key: k, id: id}
}

// credential is what the server saves about the passkey.
func (a *authenticator) credential() webauthn.Credential {
	// COSE_Key for ES256: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
	pub := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	pub = append(pub, a.key.X.FillBytes(make([]byte, 32))...)
	pub = append(pub, 0x22, 0x58, 0x20)
	pub = append(pub, a.key.Y.FillBytes(make([]byte, 32))...)
	return webauthn.Credential{ID: a.id, PublicKey: pub}
}

func (e *env) postJSON(path string, in any) (int, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(in)
	r, err := e.client.Post(e.ts.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

// passkeyLogin signs in to the app with the passkey.
func (e *env) passkeyLogin(a *authenticator, handle []byte) (int, map[string]any) {
	e.t.Helper()
	req := reqRE(body(e.get("/authorize?" + authQuery("app", "").Encode())))
	if req == "" {
		e.t.Fatal("no sign-in page")
	}
	st, begin := e.postJSON("/passkey/login/begin", map[string]string{"req": req})
	if st != http.StatusOK {
		e.t.Fatalf("login/begin: %d %v", st, begin)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "origin": e.ts.URL,
		"challenge": begin["publicKey"].(map[string]any)["challenge"]})
	rp := sha256.Sum256([]byte("127.0.0.1"))
	auth := append(rp[:], 0x05) // user present and verified
	auth = binary.BigEndian.AppendUint32(auth, 0)
	ch := sha256.Sum256(client)
	sum := sha256.Sum256(append(append([]byte(nil), auth...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, sum[:])
	if err != nil {
		e.t.Fatal(err)
	}
	return e.postJSON("/passkey/login/finish", map[string]any{"ceremony": begin["ceremony"], "credential": map[string]any{
		"id": b64(a.id), "rawId": b64(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig), "userHandle": b64(handle)},
	}})
}

// Someone who left must not get in as a new person with the same username.
func TestPasskeyDoesNotFollowUsername(t *testing.T) {
	e := setup(t)
	dir := e.srv.dir.(fakeDir)
	old, _ := dir.Lookup("anna")
	phone := newAuthenticator(t)
	handle := e.srv.passkeys.webauthnUser(old).handle
	if err := e.srv.passkeys.add(old, phone.credential(), "phone", time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, out := e.passkeyLogin(phone, handle); st != http.StatusOK {
		t.Fatalf("the passkey does not work: %d %v", st, out)
	}

	dir["anna"] = fakeUser{password: "another-password", number: 10007}
	e.client.Jar, _ = cookiejar.New(nil)
	if st, out := e.passkeyLogin(phone, handle); st != http.StatusUnauthorized {
		t.Fatalf("the earlier user's passkey was accepted: %d %v", st, out)
	}
	// The new user has no passkeys, and their own replace the earlier user's.
	id, _ := dir.Lookup("anna")
	if n := len(e.srv.passkeys.list(id)); n != 0 {
		t.Fatalf("the new user got %d passkeys", n)
	}
	key := newAuthenticator(t)
	newHandle := e.srv.passkeys.webauthnUser(id).handle
	if err := e.srv.passkeys.add(id, key.credential(), "key", time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, out := e.passkeyLogin(key, newHandle); st != http.StatusOK {
		t.Fatalf("the new user's passkey: %d %v", st, out)
	}
	e.client.Jar, _ = cookiejar.New(nil)
	if st, _ := e.passkeyLogin(phone, handle); st != http.StatusUnauthorized {
		t.Fatalf("the earlier user's passkey after a new one: %d", st)
	}
}

func TestSessionFollowsAccount(t *testing.T) {
	signedIn := func(e *env) bool {
		r := e.get("/authorize?" + authQuery("app", "").Encode())
		_ = r.Body.Close()
		return r.StatusCode == http.StatusFound
	}
	for name, change := range map[string]func(fakeDir){
		"removed":  func(d fakeDir) { delete(d, "anna") },
		"replaced": func(d fakeDir) { d["anna"] = fakeUser{password: "x", number: 10007} },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.login(authQuery("app", ""), "anna", "right-password")
			if !signedIn(e) {
				t.Fatal("no session")
			}
			dir := e.srv.dir.(fakeDir)
			before := dir["anna"]
			change(dir)
			if signedIn(e) {
				t.Fatal("the session goes on")
			}
			if st, _ := e.postJSON("/passkey/register/begin", struct{}{}); st != http.StatusUnauthorized {
				t.Fatalf("register/begin: %d", st)
			}
			// The session is gone for good.
			dir["anna"] = before
			if signedIn(e) {
				t.Fatal("the session came back")
			}
		})
	}
}

// deadDir is a directory that does not answer.
type deadDir struct{ fakeDir }

func (deadDir) Lookup(string) (Identity, error) { return Identity{}, errors.New("no answer") }

func TestSessionWithoutDirectory(t *testing.T) {
	e := setup(t)
	e.login(authQuery("app", ""), "anna", "right-password")
	dir := e.srv.dir
	e.srv.dir = deadDir{dir.(fakeDir)}
	if r := e.get("/authorize?" + authQuery("app", "").Encode()); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("without the directory: %d", r.StatusCode)
	}
	q := authQuery("app", "")
	q.Set("prompt", "none")
	if r := e.get("/authorize?" + q.Encode()); !strings.Contains(r.Header.Get("Location"), "error=temporarily_unavailable") {
		t.Fatalf("prompt=none: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	e.srv.dir = dir
	if r := e.get("/authorize?" + authQuery("app", "").Encode()); r.StatusCode != http.StatusFound {
		t.Fatalf("the session did not survive: %d", r.StatusCode)
	}
}

func TestCeremonyWorksOnce(t *testing.T) {
	st := newStore()
	now := time.Now()
	c, ok := st.openCeremony(st.sealCeremony(ceremony{Data: webauthn.SessionData{Challenge: "c"}}, now), now)
	if !ok || !st.spend(c, now) || st.spend(c, now) {
		t.Fatal("a ceremony should work exactly once")
	}
	st.gc(now.Add(ceremonyTTL + time.Second))
	if len(st.spent) != 0 {
		t.Fatal("used ceremonies are not forgotten")
	}
}

func TestSealedStateExpiresAndIsNotMixedUp(t *testing.T) {
	st := newStore()
	now := time.Now()
	tok := st.sealRequest(authRequest{ClientID: "app"}, now)
	if r, ok := st.openRequest(tok, now); !ok || r.ClientID != "app" {
		t.Fatal("cannot open the request")
	}
	if _, ok := st.openRequest(tok, now.Add(requestTTL)); ok {
		t.Error("an expired request was accepted")
	}
	if _, ok := st.openCeremony(tok, now); ok {
		t.Error("a request was accepted as a ceremony")
	}
	if _, ok := newStore().openRequest(tok, now); ok {
		t.Error("another key's request was accepted")
	}
}

func TestLargeRequestIsRefused(t *testing.T) {
	e := setup(t)
	q := authQuery("app", "")
	q.Set("state", strings.Repeat("x", maxRequest))
	if r := e.get("/authorize?" + q.Encode()); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("too large a request: %d", r.StatusCode)
	}
	// The largest one fits in the form also with the characters that grow the most.
	state := strings.Repeat("<", maxRequest-300)
	q.Set("state", state)
	if _, loc := e.login(q, "anna", "right-password"); loc == nil || loc.Query().Get("state") != state {
		t.Fatal("a large request does not work")
	}
}

// Every spelling of a username counts as the same account in the lockout.
func TestLockoutCountsAllSpellings(t *testing.T) {
	e := setup(t)
	for _, u := range []string{"anna@a", "anna@b", "Anna", " anna ", "anna @c"} {
		e.login(authQuery("app", ""), u, "wrong")
	}
	if r, _ := e.login(authQuery("app", ""), "anna@d", "right-password"); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("no lockout: %d", r.StatusCode)
	}
	// Names that cannot exist are not remembered.
	e.login(authQuery("app", ""), strings.Repeat("x", 5000), "wrong")
	if n := len(e.srv.store.failures); n != 1 {
		t.Fatalf("%d names remembered", n)
	}
}

// The whole chain with the real directory: the last account is removed and the
// username is given to someone else.
func TestDirectoryNumbersTellAccountsApart(t *testing.T) {
	d, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "k.json"))
	if err != nil {
		t.Fatal(err)
	}
	put := func() Identity {
		u, err := d.PutUser(ldap.User{UID: "anna", GivenName: "Anna", Surname: "S"})
		if err != nil {
			t.Fatal(err)
		}
		return Identity{UID: u.UID, Number: u.UIDNumber}
	}
	st, _ := openPasskeys(filepath.Join(t.TempDir(), "p.json"))
	first := put()
	if err := st.add(first, newAuthenticator(t).credential(), "phone", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteUser("anna"); err != nil {
		t.Fatal(err)
	}
	if second := put(); len(st.list(second)) != 0 {
		t.Fatalf("%+v got the passkeys of %+v", second, first)
	}
}
