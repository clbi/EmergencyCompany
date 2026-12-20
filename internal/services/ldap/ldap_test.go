package ldap

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/jimlambrt/gldap"

	"github.com/clbi/emergencycompany/internal/pki"
)

func init() {
	// Billiga parametrar i tester.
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
		t.Fatal("ogiltigt uid godtogs")
	}
	if err := d.SetPassword("alice", "kort"); err == nil {
		t.Fatal("kort lösenord godtogs")
	}
	if _, err := d.PutGroup(Group{CN: "x", Members: []string{"finns-inte"}}); err == nil {
		t.Fatal("okänd medlem godtogs")
	}
	if !d.Authenticate("alice", "rätt-lösenord-alice") || d.Authenticate("alice", "fel") || d.Authenticate("cecilia", "rätt-lösenord-cecilia") {
		t.Fatal("Authenticate")
	}
	// Uppdatering behåller lösenord och nummer.
	before, _ := d.User("alice")
	if _, err := d.PutUser(User{UID: "alice", GivenName: "Alice", Surname: "Ny"}); err != nil {
		t.Fatal(err)
	}
	after, _ := d.User("alice")
	if after.UIDNumber != before.UIDNumber || !d.Authenticate("alice", "rätt-lösenord-alice") {
		t.Fatal("uppdatering tappade lösenord eller nummer")
	}
	// Katalogen sparas och läses in igen.
	d2, err := OpenDirectory(d.path)
	if err != nil || len(d2.Users()) != 3 || len(d2.Groups()) != 1 {
		t.Fatalf("%v %v", d2.Users(), err)
	}
	// Borttagen användare försvinner ur grupper.
	if err := d.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if g := d.Groups(); len(g[0].Members) != 0 {
		t.Fatalf("%v", g)
	}
}

func startLDAP(t *testing.T, d *Directory) string {
	t.Helper()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	srv, err := NewLDAPServer(d, "exempel.se", false, nil).Server()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Run(addr) }()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; i < 100 && !srv.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return addr
}

func TestLDAPBindAndSearch(t *testing.T) {
	addr := startLDAP(t, newDir(t))
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	search := func(base, filter string, attrs ...string) (*goldap.SearchResult, error) {
		return c.Search(goldap.NewSearchRequest(base, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil))
	}
	if _, err := search("dc=exempel,dc=se", "(uid=*)"); err == nil {
		t.Fatal("anonym sökning tilläts")
	}
	if err := c.Bind("uid=alice,ou=people,dc=exempel,dc=se", "fel"); err == nil {
		t.Fatal("fel lösenord godtogs")
	}
	if err := c.Bind("cecilia", "rätt-lösenord-cecilia"); err == nil {
		t.Fatal("avstängd användare kunde logga in")
	}
	if err := c.Bind("alice@exempel.se", "rätt-lösenord-alice"); err != nil {
		t.Fatal(err)
	}
	// En storleksgräns som precis räcker är inte överskriden.
	if res, err := c.Search(goldap.NewSearchRequest("uid=alice,ou=people,dc=exempel,dc=se", goldap.ScopeBaseObject,
		goldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", nil, nil)); err != nil || len(res.Entries) != 1 {
		t.Fatalf("storleksgräns 1: %v", err)
	}
	if _, err := search("dc=exempel,dc=se", "(uid=*)"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(goldap.NewSearchRequest("dc=exempel,dc=se", goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 1, 0, false, "(uid=*)", nil, nil)); !goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
		t.Fatalf("storleksgräns överskriden: %v", err)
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
			t.Fatal("attribut som inte efterfrågats skickades")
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
		t.Fatalf("gruppsökning: %v", res.Entries)
	}
	res, _ = search("dc=exempel,dc=se", "(!(objectClass=person))", "dn")
	if len(res.Entries) != 4 { // bas, två ou, en grupp
		t.Fatalf("NOT: %d", len(res.Entries))
	}
	one, err := c.Search(goldap.NewSearchRequest("dc=exempel,dc=se", goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"dn"}, nil))
	if err != nil || len(one.Entries) != 2 {
		t.Fatalf("one level: %v %v", one, err)
	}
	if _, err := search("dc=annat,dc=se", "(uid=*)"); err == nil {
		t.Fatal("sökning utanför basen godtogs")
	}
	if res, err := search("dc=exempel,dc=se", "(uidNumber>=10001)", "uid"); err != nil || len(res.Entries) != 2 {
		t.Fatalf(">=: %v %v", res, err)
	}
	if err := c.Add(goldap.NewAddRequest("uid=x,ou=people,dc=exempel,dc=se", nil)); err == nil {
		t.Fatal("LDAP-skrivning godtogs")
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
		t.Fatalf("kort lösenord: %d", code)
	}
	if code, _ := do("PUT", "/v1/users/david/password", map[string]string{"password": "ett-långt-lösenord"}); code != 204 {
		t.Fatalf("lösenord: %d", code)
	}
	code, body := do("GET", "/v1/users", nil)
	if code != 200 || bytes.Contains(body, []byte("argon2")) {
		t.Fatalf("lösenordshash läckte: %s", body)
	}
	if code, _ := do("PUT", "/v1/groups/alla", Group{Members: []string{"alice", "david"}}); code != 200 {
		t.Fatalf("grupp: %d", code)
	}
	if code, _ := do("DELETE", "/v1/users/finns-inte", nil); code != 404 {
		t.Fatalf("radera okänd: %d", code)
	}
	if !d.Authenticate("david", "ett-långt-lösenord") {
		t.Fatal("lösenordet sattes inte")
	}

	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13}}}
	if _, err := anon.Get(srv.URL + "/v1/users"); err == nil {
		t.Fatal("admin-API:t nåddes utan klientcertifikat")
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
	srv, err := NewLDAPServer(newDir(t), "exempel.se", false, nil).Server()
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	go func() {
		_ = srv.Run(addr, gldap.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	}()
	defer func() { _ = srv.Stop() }()
	var c *goldap.Conn
	for i := 0; i < 100; i++ {
		if c, err = goldap.DialURL("ldaps://"+addr, goldap.DialWithTLSConfig(&tls.Config{RootCAs: ca.Pool()})); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	ls := NewLDAPServer(d, "exempel.se", false, nil)
	hash, err := HashPassword("tjänstelösenord-123")
	if err != nil {
		t.Fatal(err)
	}
	ls.Services = map[string]string{"idp": hash}
	srv, err := ls.Server()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Run(addr) }()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; i < 100 && !srv.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Bind("cn=idp,ou=services,dc=exempel,dc=se", "fel"); err == nil {
		t.Fatal("fel lösenord godtogs")
	}
	if err := c.Bind("cn=okand,ou=services,dc=exempel,dc=se", "tjänstelösenord-123"); err == nil {
		t.Fatal("okänt tjänstekonto godtogs")
	}
	if err := c.Bind("cn=idp,ou=services,dc=exempel,dc=se", "tjänstelösenord-123"); err != nil {
		t.Fatal(err)
	}
	res, err := c.Search(goldap.NewSearchRequest("ou=people,dc=exempel,dc=se", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, "(uid=alice)", nil, nil))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("sökning som tjänstekonto: %v", err)
	}
}

func TestNTHash(t *testing.T) {
	// Känt värde: NT-hashen för "password".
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
		t.Fatalf("lösenord: %d", code)
	}
	if code, body := do(dirigent, "GET", "/v1/users/erik", nil); code != 200 || bytes.Contains(body, []byte(NTHash("password-1234"))) {
		t.Fatalf("NT-hashen läckte i vanliga API:t: %s", body)
	}
	if code, _ := do(dirigent, "GET", "/v1/sync", nil); code != 403 {
		t.Fatalf("dirigenten fick hämta synken: %d", code)
	}
	if code, _ := do(samba, "PUT", "/v1/users/erik/password", map[string]string{"password": "password-9999"}); code != 403 {
		t.Fatalf("synkklienten fick sätta lösenord: %d", code)
	}
	// Filservern hämtar hashar utan att ta klartextlösenordet från Samba AD.
	code, body := do(samba, "GET", "/v1/sync?losenord=nej", nil)
	if code != 200 || bytes.Contains(body, []byte("password-1234")) || !bytes.Contains(body, []byte(NTHash("password-1234"))) {
		t.Fatalf("synk utan lösenord: %d %s", code, body)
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
		t.Fatalf("synkad användare: %+v", erik)
	}
	_, body = do(samba, "GET", "/v1/sync", nil)
	if bytes.Contains(body, []byte("password-1234")) {
		t.Fatal("lösenordet i klartext lämnades ut två gånger")
	}
}
