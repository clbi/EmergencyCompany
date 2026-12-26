package chat

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// The people and groups come from the real directory over LDAPS, with the
// chat's service account.
func TestReadDirectory(t *testing.T) {
	d, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "directory.json"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := ldap.HashPassword("service-password")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.LoadOrCreateCA(t.TempDir(), "Test CA")
	if err != nil {
		t.Fatal(err)
	}
	crt, err := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ls := ldap.NewLDAPServer(d, "contoso.se", false, nil)
	ls.Services = map[string]string{"chat": hash}
	srv, err := ls.Server()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	go func() {
		_ = srv.Run(addr, gldap.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{crt}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; i < 100 && !srv.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	base := ldap.BaseDN("contoso.se")
	dir := &ldapDirectory{cfg: LDAPConfig{URL: "ldaps://" + addr, BaseDN: base, BindDN: ldap.ServiceDN(base, "chat"), BindPassword: "service-password"},
		adminGroup: "admins", tls: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	if _, _, err := dir.Read(); err == nil {
		t.Error("an empty directory would sign everyone out")
	}
	for _, u := range []ldap.User{
		{UID: "bo", GivenName: "Bo", Surname: "Ek", Disabled: true},
		{UID: "anna", GivenName: "Anna", Surname: "Berg", Title: "Finance manager"},
	} {
		if _, err := d.PutUser(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range []ldap.Group{{CN: "admins", Members: []string{"anna"}}, {CN: "finance", Members: []string{"anna", "bo"}}} {
		if _, err := d.PutGroup(g); err != nil {
			t.Fatal(err)
		}
	}
	people, groups, err := dir.Read()
	if err != nil {
		t.Fatal(err)
	}
	find := func(uid string) Person {
		i := slices.IndexFunc(people, func(p Person) bool { return p.UID == uid })
		if i < 0 {
			t.Fatalf("%s is missing in %+v", uid, people)
		}
		return people[i]
	}
	if p := find("anna"); p.Name != "Anna Berg" || p.Title != "Finance manager" || !p.Admin || !p.Active || p.Number == 0 {
		t.Errorf("%+v", p)
	}
	if p := find("bo"); p.Active || p.Admin || p.Number == find("anna").Number {
		t.Errorf("%+v", p)
	}
	i := slices.IndexFunc(groups, func(g Group) bool { return g.Name == "finance" })
	if i < 0 {
		t.Fatalf("%+v", groups)
	}
	slices.Sort(groups[i].Members)
	if !slices.Equal(groups[i].Members, []string{"anna", "bo"}) {
		t.Errorf("%+v", groups[i])
	}
	dir.cfg.BindPassword = "wrong"
	if _, _, err := dir.Read(); err == nil {
		t.Error("a wrong password was accepted")
	}
}
