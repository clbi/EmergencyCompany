//go:build sambaintegration

// Runs in the Samba image as root with CAP_SYS_ADMIN, see
// .github/workflows/samba-image.yml.
package sambaad

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func containerIP(t *testing.T) string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	t.Fatal("no address")
	return ""
}

func TestSambaADAgainstKatalog(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ip := containerIP(t)
	// No t.TempDir: samba writes to the directory until the container stops.
	tmp, err := os.MkdirTemp("", "sambaad")
	must(t, err)

	// The directory: anna got a password before Samba existed (only NT hash), bo
	// after (plain text once).
	dir, err := ldap.OpenDirectory(filepath.Join(tmp, "katalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []ldap.User{{UID: "anna", GivenName: "Anna", Surname: "Ek"}, {UID: "bo", GivenName: "Bo", Surname: "Al"}} {
		if _, err := dir.PutUser(u); err != nil {
			t.Fatal(err)
		}
	}
	must(t, dir.SetPassword("anna", "Annas-losen-123"))
	dir.SyncClients = []string{"sambaad"}
	must(t, dir.SetPassword("bo", "Bos-losenord-456"))
	_, err = dir.PutGroup(ldap.Group{CN: "admins", Members: []string{"anna"}})
	must(t, err)
	_, err = dir.PutGroup(ldap.Group{CN: "ekonomi", Members: []string{"anna", "bo"}})
	must(t, err)

	ca, _ := pki.NewCA("dirigent")
	srvCert, _ := ca.IssueKeyPair("ldap", pki.Server, []string{"127.0.0.1"}, time.Hour)
	cliCert, _ := ca.IssueKeyPair("sambaad", pki.Client, nil, time.Hour)
	kat := httptest.NewUnstartedServer(ldap.AdminHandler(dir, nil))
	kat.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	kat.StartTLS()
	defer kat.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{cliCert}, MinVersion: tls.VersionTLS13}}}

	s := &Samba{Dir: filepath.Join(tmp, "samba"), Realm: "ad.exempel.se", Run: ExecRunner}
	must(t, s.Provision(ctx, ProvisionOptions{NetBIOS: "EXEMPEL", HostName: "dc1", IP: ip, AdminPassword: "Admin-losen-789"}))
	must(t, s.CreateJoinAccount(ctx, "Join-losen-321"))
	krb, err := s.Krb5Conf()
	must(t, err)
	must(t, os.WriteFile("/etc/krb5.conf", krb, 0o644))
	must(t, os.WriteFile("/etc/resolv.conf", []byte("nameserver "+ip+"\nsearch ad.exempel.se\n"), 0o644))
	shares := map[string]string{"gemensam": filepath.Join(tmp, "u", "gemensam"), "hem": filepath.Join(tmp, "u", "hem")}
	must(t, s.AddShares(shares))

	sambaCtx, stopSamba := context.WithCancel(ctx)
	defer stopSamba()
	go func() { _ = runSamba(sambaCtx, s, log) }()

	st, _ := LoadState(filepath.Join(tmp, "synk.json"))
	must(t, syncOnce(ctx, client, kat.URL, s, st, filepath.Join(tmp, "synk.json"), log))
	f := &fileServer{s: s, shares: shares, log: log}
	f.ensure(ctx, st)
	if !f.done[filepath.Join(shares["hem"], "anna")] || !f.done[shares["gemensam"]] {
		t.Fatalf("the shares got no permissions: %v", f.done)
	}

	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "445"), time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		if i > 60 {
			t.Fatal("samba did not start")
		}
		time.Sleep(time.Second)
	}
	time.Sleep(3 * time.Second)

	run := func(stdin string, name string, args ...string) (string, error) {
		out, err := ExecRunner(ctx, stdin, name, args...)
		return string(out), err
	}
	if os.Getenv("SAMBA_DEBUG") != "" {
		for _, d := range []string{shares["hem"], filepath.Join(shares["hem"], "anna")} {
			o, e := run("", "samba-tool", "ntacl", "get", "--as-sddl", d, "--configfile="+s.conf())
			t.Logf("%s: %s %v", d, o, e)
			o, e = run("", "getfacl", "-n", d)
			t.Logf("%s %v", o, e)
		}
		o, _ := run("", "cat", s.conf())
		t.Log(o)
	}
	// anna signs in with the NT hash from the directory (NTLM) and reaches her home directory.
	if out, err := run("", "smbclient", "//"+ip+"/hem", "-U", "EXEMPEL\\anna%Annas-losen-123", "-c", "cd anna; mkdir dokument; ls"); err != nil || !strings.Contains(out, "dokument") {
		t.Fatalf("anna in hem: %v\n%s", err, out)
	}
	// bo got the password in plain text, so Kerberos with AES works.
	if out, err := run("Bos-losenord-456\n", "kinit", "bo@AD.EXEMPEL.SE"); err != nil {
		t.Fatalf("kinit bo: %v %s", err, out)
	}
	if out, err := run("", "klist", "-e"); err != nil || !strings.Contains(out, "aes256") {
		t.Fatalf("bo lacks an AES ticket: %v\n%s", err, out)
	}
	if out, err := run("", "smbclient", "//dc1.ad.exempel.se/gemensam", "--use-kerberos=required", "-c", "mkdir rapporter; ls"); err != nil || !strings.Contains(out, "rapporter") {
		t.Fatalf("bo in gemensam with Kerberos: %v\n%s", err, out)
	}
	// bo does not reach anna's home directory.
	if out, err := run("", "smbclient", "//"+ip+"/hem", "-U", "EXEMPEL\\bo%Bos-losenord-456", "-c", "cd anna; ls"); err == nil && strings.Contains(out, "dokument") {
		t.Fatalf("bo got at anna's home directory:\n%s", out)
	}
	// anna is a domain administrator via the directory's admins.
	if out, err := run("", "samba-tool", "group", "listmembers", "Domain Admins", "--configfile="+s.conf()); err != nil || !strings.Contains(out, "anna") {
		t.Fatalf("Domain Admins: %v %s", err, out)
	}
	// The join account may create computer accounts but not users.
	if out, err := run("", "samba-tool", "computer", "create", "PC-0001", "-H", "ldap://"+ip, "-U", "EXEMPEL\\ec-join%Join-losen-321"); err != nil {
		t.Fatalf("ec-join cannot create a computer: %v %s", err, out)
	}
	if _, err := run("", "samba-tool", "user", "create", "intruder", "Hemligt-12345", "-H", "ldap://"+ip, "-U", "EXEMPEL\\ec-join%Join-losen-321"); err == nil {
		t.Fatal("ec-join could create a user")
	}
	// DNS for the domain exists, so Windows finds the domain controller.
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, "53"))
	}}
	if _, srvs, err := r.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs.ad.exempel.se"); err != nil || len(srvs) == 0 {
		t.Fatalf("SRV for the domain controller: %v", err)
	}

	// Changes in the directory follow: bo is disabled and changes password.
	u, _ := dir.User("bo")
	u.Disabled = true
	_, err = dir.PutUser(u)
	must(t, err)
	must(t, syncOnce(ctx, client, kat.URL, s, st, filepath.Join(tmp, "synk.json"), log))
	if _, err := run("", "smbclient", "//"+ip+"/gemensam", "-U", "EXEMPEL\\bo%Bos-losenord-456", "-c", "ls"); err == nil {
		t.Fatal("a disabled user got in")
	}
	if ops := Plan(dir.Sync(), st); len(ops) != 0 {
		t.Fatalf("the sync does not converge: %v", kinds(ops))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
