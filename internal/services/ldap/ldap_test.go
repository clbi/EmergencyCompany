package ldap

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/clbi/emergencycompany/internal/pki"
)

func init() {
	// Cheap parameters in tests.
	argonParams.Memory, argonParams.Time = 1024, 1
}

func newDir(t *testing.T) *Directory {
	t.Helper()
	d, err := OpenDirectory(filepath.Join(t.TempDir(), "directory.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []User{
		{UID: "alice", GivenName: "Alice", Surname: "Andersson", Mail: "alice@exempel.se"},
		{UID: "bertil", GivenName: "Bertil", Surname: "Berg"},
		{UID: "cecilia", GivenName: "Cecilia", Surname: "Ceder", Disabled: true},
	} {
		if _, err := d.PutUser(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, uid := range []string{"alice", "bertil", "cecilia"} {
		if err := d.SetPassword(uid, "rätt-lösenord-"+uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.PutGroup(Group{CN: "ekonomi", Members: []string{"alice"}}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDirectoryRules(t *testing.T) {
	d := newDir(t)
	if _, err := d.PutUser(User{UID: "Ogiltig Namn", GivenName: "a", Surname: "b"}); err == nil {
		t.Fatal("invalid uid was accepted")
	}
	if err := d.SetPassword("alice", "kort"); err == nil {
		t.Fatal("short password was accepted")
	}
	if _, err := d.PutGroup(Group{CN: "x", Members: []string{"does-not-exist"}}); err == nil {
		t.Fatal("unknown member was accepted")
	}
	if !d.Authenticate("alice", "rätt-lösenord-alice") || d.Authenticate("alice", "fel") || d.Authenticate("cecilia", "rätt-lösenord-cecilia") {
		t.Fatal("Authenticate")
	}
	// An update keeps password and number.
	before, _ := d.User("alice")
	if _, err := d.PutUser(User{UID: "alice", GivenName: "Alice", Surname: "Ny"}); err != nil {
		t.Fatal(err)
	}
	after, _ := d.User("alice")
	if after.UIDNumber != before.UIDNumber || !d.Authenticate("alice", "rätt-lösenord-alice") {
		t.Fatal("update lost password or number")
	}
	// The directory is saved and read in again.
	d2, err := OpenDirectory(d.path)
	if err != nil || len(d2.Users()) != 3 || len(d2.Groups()) != 1 {
		t.Fatalf("%v %v", d2.Users(), err)
	}
	// A removed user disappears from groups.
	if err := d.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if g := d.Groups(); len(g[0].Members) != 0 {
		t.Fatalf("%v", g)
	}
}

func TestPhoneAndRole(t *testing.T) {
	d := newDir(t)
	put := func(phone, title string) (User, error) {
		return d.PutUser(User{UID: "alice", GivenName: "Alice", Surname: "Andersson", Phone: phone, Title: title})
	}
	for _, bad := range [][2]string{{"none", ""}, {"070\n1", ""}, {strings.Repeat("0", 90), ""}, {"", "a\nb"}, {"", strings.Repeat("x", 129)}} {
		if _, err := put(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"", "112", "+46 (0)70-123 45 67", "växel 08-123 45 ankn. 12"} {
		if u, err := put(" "+ok+" ", " Ekonomichef "); err != nil || u.Phone != ok || u.Title != "Ekonomichef" {
			t.Errorf("%q: %+v %v", ok, u, err)
		}
	}
	for _, e := range d.Entries("dc=exempel,dc=se", "exempel.se") {
		if strings.HasPrefix(e.DN, "uid=alice,") && (e.Attrs["telephonenumber"] == nil || e.Attrs["title"][0] != "Ekonomichef") {
			t.Errorf("entry: %v", e.Attrs)
		}
	}
}

func startLDAP(t *testing.T, ls *LDAPServer, cfg *tls.Config) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if cfg != nil {
		l = tls.NewListener(l, cfg)
	}
	srv := ls.Server()
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Close)
	return addr
}

func TestLDAPBindAndSearch(t *testing.T) {
	addr := startLDAP(t, NewLDAPServer(newDir(t), "exempel.se", false, nil), nil)
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	search := func(base, filter string, attrs ...string) (*goldap.SearchResult, error) {
		return c.Search(goldap.NewSearchRequest(base, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil))
	}
	if _, err := search("dc=exempel,dc=se", "(uid=*)"); err == nil {
		t.Fatal("anonymous search was allowed")
	}
	if err := c.Bind("uid=alice,ou=people,dc=exempel,dc=se", "fel"); err == nil {
		t.Fatal("wrong password was accepted")
	}
	if err := c.Bind("cecilia", "rätt-lösenord-cecilia"); err == nil {
		t.Fatal("a disabled user could sign in")
	}
	if err := c.Bind("alice@exempel.se", "rätt-lösenord-alice"); err != nil {
		t.Fatal(err)
	}
	// A size limit that is just enough is not exceeded.
	if res, err := c.Search(goldap.NewSearchRequest("uid=alice,ou=people,dc=exempel,dc=se", goldap.ScopeBaseObject,
		goldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", nil, nil)); err != nil || len(res.Entries) != 1 {
		t.Fatalf("size limit 1: %v", err)
	}
	if _, err := search("dc=exempel,dc=se", "(uid=*)"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(goldap.NewSearchRequest("dc=exempel,dc=se", goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 1, 0, false, "(uid=*)", nil, nil)); !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
		t.Fatalf("size limit exceeded: %v", err)
	}
	if err := c.Bind("uid=Alice, ou=People,dc=exempel,dc=se", "rätt-lösenord-alice"); err != nil {
		t.Fatal(err)
	}

	res, err := search("dc=exempel,dc=se", "(&(objectClass=inetOrgPerson)(|(uid=a*)(sn=Berg)))", "uid", "mail", "memberOf")
	if err != nil {
		t.Fatal(err)
	}
	var uids []string
	for _, e := range res.Entries {
		uids = append(uids, e.GetAttributeValue("uid"))
		if e.GetAttributeValue("givenName") != "" {
			t.Fatal("attributes that were not requested were sent")
		}
	}
	sort.Strings(uids)
	if len(uids) != 2 || uids[0] != "alice" || uids[1] != "bertil" {
		t.Fatalf("uids: %v", uids)
	}
	res, _ = search("dc=exempel,dc=se", "(uid=alice)", "memberOf", "mail")
	if res.Entries[0].GetAttributeValue("memberOf") != "cn=ekonomi,ou=groups,dc=exempel,dc=se" || res.Entries[0].GetAttributeValue("mail") != "alice@exempel.se" {
		t.Fatalf("%v", res.Entries[0])
	}
	res, _ = search("ou=groups,dc=exempel,dc=se", "(member=uid=alice,ou=people,dc=exempel,dc=se)", "cn")
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("cn") != "ekonomi" {
		t.Fatalf("group search: %v", res.Entries)
	}
	res, _ = search("dc=exempel,dc=se", "(!(objectClass=person))", "dn")
	if len(res.Entries) != 4 { // base, two ous, one group
		t.Fatalf("NOT: %d", len(res.Entries))
	}
	one, err := c.Search(goldap.NewSearchRequest("dc=exempel,dc=se", goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"dn"}, nil))
	if err != nil || len(one.Entries) != 2 {
		t.Fatalf("one level: %v %v", one, err)
	}
	if _, err := search("dc=annat,dc=se", "(uid=*)"); err == nil {
		t.Fatal("search outside the base was accepted")
	}
	if res, err := search("dc=exempel,dc=se", "(uidNumber>=10001)", "uid"); err != nil || len(res.Entries) != 2 {
		t.Fatalf(">=: %v %v", res, err)
	}
	if err := c.Add(goldap.NewAddRequest("uid=x,ou=people,dc=exempel,dc=se", nil)); err == nil {
		t.Fatal("LDAP write was accepted")
	}
}

func TestAdminAPIRequiresClientCert(t *testing.T) {
	d := newDir(t)
	ca, _ := pki.NewCA("dirigent")
	srvCert, _ := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	cliCert, _ := ca.IssueKeyPair("dirigent", pki.Client, nil, time.Hour)
	srv := httptest.NewUnstartedServer(AdminHandler(d, nil))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{cliCert}, MinVersion: tls.VersionTLS13}}}

	do := func(method, path string, body any) (int, []byte) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(b))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}
	if code, _ := do("PUT", "/v1/users/david", User{GivenName: "David", Surname: "Dahl"}); code != 200 {
		t.Fatalf("skapa: %d", code)
	}
	if code, _ := do("PUT", "/v1/users/david/password", map[string]string{"password": "kort"}); code != 422 {
		t.Fatalf("short password: %d", code)
	}
	if code, _ := do("PUT", "/v1/users/david/password", map[string]string{"password": "ett-långt-lösenord"}); code != 204 {
		t.Fatalf("password: %d", code)
	}
	code, body := do("GET", "/v1/users", nil)
	if code != 200 || bytes.Contains(body, []byte("argon2")) {
		t.Fatalf("password hash leaked: %s", body)
	}
	if code, _ := do("PUT", "/v1/groups/alla", Group{Members: []string{"alice", "david"}}); code != 200 {
		t.Fatalf("grupp: %d", code)
	}
	if code, _ := do("DELETE", "/v1/users/does-not-exist", nil); code != 404 {
		t.Fatalf("delete unknown: %d", code)
	}
	if !d.Authenticate("david", "ett-långt-lösenord") {
		t.Fatal("the password was not set")
	}

	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13}}}
	if _, err := anon.Get(srv.URL + "/v1/users"); err == nil {
		t.Fatal("the admin API was reached without a client certificate")
	}
}

func TestBaseDN(t *testing.T) {
	if BaseDN("Exempel.SE.") != "dc=exempel,dc=se" {
		t.Fatal(BaseDN("Exempel.SE."))
	}
	if !InScope("uid=a,ou=people,dc=x", "dc=x", 2) || InScope("uid=a,ou=people,dc=x", "dc=x", 1) || !InScope("ou=people,dc=x", "dc=x", 1) {
		t.Fatal("InScope")
	}
}

func TestLDAPS(t *testing.T) {
	ca, _ := pki.NewCA("dirigent")
	cert, _ := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	addr := startLDAP(t, NewLDAPServer(newDir(t), "exempel.se", false, nil),
		&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	c, err := goldap.DialURL("ldaps://"+addr, goldap.DialWithTLSConfig(&tls.Config{RootCAs: ca.Pool()}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Bind("alice", "rätt-lösenord-alice"); err != nil {
		t.Fatal(err)
	}
}

func TestServiceAccountBind(t *testing.T) {
	d := newDir(t)
	ls := NewLDAPServer(d, "exempel.se", false, nil)
	hash, err := HashPassword("tjänstelösenord-123")
	if err != nil {
		t.Fatal(err)
	}
	ls.Services = map[string]ServiceAccount{"idp": {PasswordHash: hash}, "computers": {PasswordHash: hash, SignInOnly: true}}
	addr := startLDAP(t, ls, nil)
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Bind("cn=idp,ou=services,dc=exempel,dc=se", "fel"); err == nil {
		t.Fatal("wrong password was accepted")
	}
	if err := c.Bind("cn=okand,ou=services,dc=exempel,dc=se", "tjänstelösenord-123"); err == nil {
		t.Fatal("unknown service account was accepted")
	}
	if err := c.Bind("cn=idp,ou=services,dc=exempel,dc=se", "tjänstelösenord-123"); err != nil {
		t.Fatal(err)
	}
	res, err := c.Search(goldap.NewSearchRequest("ou=people,dc=exempel,dc=se", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, "(uid=alice)", nil, nil))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("search as service account: %v", err)
	}
	if res.Entries[0].GetAttributeValue("mail") == "" {
		t.Error("the identity service does not see the mail address")
	}

	// The account on the Ubuntu computers sees what signing in takes, and cannot
	// find out the rest by asking for it either.
	if err := c.Bind("cn=computers,ou=services,dc=exempel,dc=se", "tjänstelösenord-123"); err != nil {
		t.Fatal(err)
	}
	search := func(filter string) []*goldap.Entry {
		t.Helper()
		res, err := c.Search(goldap.NewSearchRequest("dc=exempel,dc=se", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, filter, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		return res.Entries
	}
	es := search("(uid=alice)")
	if len(es) != 1 || es[0].GetAttributeValue("mail") != "" || es[0].GetAttributeValue("memberOf") != "" {
		t.Fatalf("%+v", es)
	}
	if uid := es[0].GetAttributeValue("uidNumber"); uid == "" || es[0].GetAttributeValue("gidNumber") != uid {
		t.Errorf("the user has not a group of their own: %+v", es[0])
	}
	if es := search("(mail=*)"); len(es) != 0 {
		t.Errorf("found by mail address: %+v", es)
	}
}

func TestNTHash(t *testing.T) {
	// Known value: the NT hash for "password".
	if got := NTHash("password"); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("NTHash = %s", got)
	}
}

func TestSyncOnlyForSyncClients(t *testing.T) {
	d := newDir(t)
	d.SyncClients = []string{"sambaad"}
	ca, _ := pki.NewCA("dirigent")
	srvCert, _ := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(AdminHandler(d, nil))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	clientFor := func(name string) *http.Client {
		c, _ := ca.IssueKeyPair(name, pki.Client, nil, time.Hour)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13}}}
	}
	do := func(c *http.Client, method, path string, body any) (int, []byte) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(b))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}
	dirigent, samba := clientFor("dirigent"), clientFor("sambaad")
	if code, _ := do(dirigent, "PUT", "/v1/users/erik", User{GivenName: "Erik", Surname: "Ek"}); code != 200 {
		t.Fatalf("skapa: %d", code)
	}
	if code, _ := do(dirigent, "PUT", "/v1/users/erik/password", map[string]string{"password": "password-1234"}); code != 204 {
		t.Fatalf("password: %d", code)
	}
	if code, body := do(dirigent, "GET", "/v1/users/erik", nil); code != 200 || bytes.Contains(body, []byte(NTHash("password-1234"))) {
		t.Fatalf("the NT hash leaked in the ordinary API: %s", body)
	}
	if code, _ := do(dirigent, "GET", "/v1/sync", nil); code != 403 {
		t.Fatalf("the conductor could fetch the sync: %d", code)
	}
	if code, _ := do(samba, "PUT", "/v1/users/erik/password", map[string]string{"password": "password-9999"}); code != 403 {
		t.Fatalf("the sync client could set passwords: %d", code)
	}
	// The file server fetches hashes without taking the plain-text password from Samba AD.
	code, body := do(samba, "GET", "/v1/sync?losenord=nej", nil)
	if code != 200 || bytes.Contains(body, []byte("password-1234")) || !bytes.Contains(body, []byte(NTHash("password-1234"))) {
		t.Fatalf("sync without password: %d %s", code, body)
	}
	code, body = do(samba, "GET", "/v1/sync", nil)
	var sd SyncData
	if code != 200 || json.Unmarshal(body, &sd) != nil {
		t.Fatalf("synk: %d %s", code, body)
	}
	var erik *SyncUser
	for i := range sd.Users {
		if sd.Users[i].UID == "erik" {
			erik = &sd.Users[i]
		}
	}
	if erik == nil || erik.NTHash != NTHash("password-1234") || erik.Password != "password-1234" || erik.PasswordHash != "" {
		t.Fatalf("synced user: %+v", erik)
	}
	_, body = do(samba, "GET", "/v1/sync", nil)
	if bytes.Contains(body, []byte("password-1234")) {
		t.Fatal("the plain-text password was handed out twice")
	}
}

// Everyone and every group has a mailbox, and the addresses do not collide.
func TestMailAddresses(t *testing.T) {
	d, err := OpenDirectory(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []User{{UID: "anna", Mail: "Anna.Berg@exempel.se"}, {UID: "bo", Mail: "bo@annat.se"}, {UID: "cia", Mail: "anna@exempel.se"},
		{UID: "dan", Mail: "anna.berg@exempel.se"}, {UID: "abuse"}, {UID: "it"}, {UID: "eva", Mail: "10000.anna@exempel.se"}} {
		u.GivenName, u.Surname = "A", "B"
		if _, err := d.PutUser(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range []Group{{CN: "admins", Members: []string{"anna"}}, {CN: "it", Members: []string{}}, {CN: "ekonomi", Members: []string{}}} {
		if _, err := d.PutGroup(g); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	for _, e := range d.Entries("dc=exempel,dc=se", "exempel.se") {
		if strings.HasPrefix(e.DN, "uid=") || strings.HasPrefix(e.DN, "cn=") {
			name, _, _ := strings.Cut(e.DN, ",")
			got[name] = strings.Join(append(e.Attrs[strings.ToLower(AttrMailbox)], e.Attrs[strings.ToLower(AttrMailAlias)]...), " ")
		}
	}
	for k, want := range map[string]string{
		"uid=anna": "10000.anna@exempel.se anna.berg@exempel.se anna@exempel.se", "uid=bo": "10001.bo@exempel.se bo@exempel.se", "uid=cia": "10002.cia@exempel.se cia@exempel.se", "uid=dan": "10003.dan@exempel.se dan@exempel.se",
		"cn=admins": "20000.admins@exempel.se admins@exempel.se postmaster@exempel.se hostmaster@exempel.se", "cn=it": "", "uid=eva": "10006.eva@exempel.se eva@exempel.se", "cn=ekonomi": "20002.ekonomi@exempel.se ekonomi@exempel.se"} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}
}

// Other services recognise an account by its number, so a number must not come
// back when the newest account or group has been removed, also after a restart.
func TestNumbersAreNeverReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.json")
	d, err := OpenDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	user := func() int {
		u, err := d.PutUser(User{UID: "anna", GivenName: "Anna", Surname: "S"})
		if err != nil {
			t.Fatal(err)
		}
		return u.UIDNumber
	}
	group := func() int {
		g, err := d.PutGroup(Group{CN: "ekonomi"})
		if err != nil {
			t.Fatal(err)
		}
		return g.GIDNumber
	}
	u, g := user(), group()
	if u != firstUIDNumber || g != firstGIDNumber {
		t.Fatalf("first numbers: %d %d", u, g)
	}
	if user() != u || group() != g {
		t.Fatal("an update changed the number")
	}
	for range 2 {
		if err := errors.Join(d.DeleteUser("anna"), d.DeleteGroup("ekonomi")); err != nil {
			t.Fatal(err)
		}
		if d, err = OpenDirectory(path); err != nil {
			t.Fatal(err)
		}
		nu, ng := user(), group()
		if nu <= u || ng <= g {
			t.Fatalf("numbers reused: %d after %d, %d after %d", nu, u, ng, g)
		}
		u, g = nu, ng
	}
}

// Checking a password takes 19 MB. A stranger who sends many sign-ins at once must
// not make the service use that for each of them.
func TestManySignInsDoNotFillMemory(t *testing.T) {
	old, oldHash := argonParams, dummyHash
	argonParams.Memory = 19 * 1024
	var err error
	dummyHash, err = HashPassword("no-user-has-this-password")
	if err != nil {
		t.Fatal(err)
	}
	argonParams = old
	t.Cleanup(func() { dummyHash = oldHash })
	addr := startLDAP(t, NewLDAPServer(newDir(t), "exempel.se", false, nil), nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	const n = 60
	bind := append([]byte{0x30, 0x15, 2, 1, 1, 0x60, 0x10, 2, 1, 3, 4, 6}, "nobody\x80\x03xxx"...)
	if _, err := c.Write(bytes.Repeat(bind, n)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	var most uint64
	answer := make([]byte, 14) // each answer is this long
	for range n {
		if _, err := io.ReadFull(c, answer); err != nil {
			t.Fatal(err)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		most = max(most, m.HeapInuse)
	}
	if most > 200<<20 {
		t.Fatalf("%d MB in use", most>>20)
	}
}
