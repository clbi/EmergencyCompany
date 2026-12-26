package mail

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/runtime"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

// sink is a mail server somewhere on the internet.
type sink struct {
	net.Listener
	got chan string
}

func newSink(t *testing.T) *sink {
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{l, make(chan string, 10)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { _ = l.Close() })
	return s
}

func (s *sink) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	say := func(l string) { _, _ = io.WriteString(c, l+"\r\n") }
	say("220 sink")
	buf := make([]byte, 0, 1<<16)
	line := func() (string, bool) {
		for {
			if i := strings.Index(string(buf), "\r\n"); i >= 0 {
				l := string(buf[:i])
				buf = buf[i+2:]
				return l, true
			}
			b := make([]byte, 4096)
			n, err := c.Read(b)
			if err != nil {
				return "", false
			}
			buf = append(buf, b[:n]...)
		}
	}
	for {
		l, ok := line()
		if !ok {
			return
		}
		switch strings.ToUpper(strings.Fields(l + " x")[0]) {
		case "DATA":
			say("354 go")
			var m []string
			for {
				l, ok := line()
				if !ok {
					return
				}
				if l == "." {
					break
				}
				m = append(m, l)
			}
			s.got <- strings.Join(m, "\r\n")
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// TestRealMail runs the real mail server and the real webmail against the
// real directory. It takes a minute and needs root, podman and the images;
// run with EC_MAIL_TEST=1.
func TestRealMail(t *testing.T) {
	if os.Getenv("EC_MAIL_TEST") == "" {
		t.Skip("set EC_MAIL_TEST=1 (needs root, podman and the images)")
	}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "")
	}
	const (
		domain = "contoso.se"
		host   = "mail." + domain
		pw     = "Correct-horse-12"
		outer  = "host.containers.internal"
	)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	ca, err := pki.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pki.EncodeCert(ca.Cert))
	issue := func(names ...string) (tls.Certificate, string, string) {
		c, err := ca.IssueKeyPair(names[0], pki.Server, names, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		k, err := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		return c, string(pki.EncodeCert(c.Leaf)), string(k)
	}

	// The directory, on the host.
	dir, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "directory.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []ldap.User{{UID: "anna", GivenName: "Anna", Surname: "Åkesson", Mail: "anna.akesson@contoso.se"}, {UID: "bo", GivenName: "Bo", Surname: "Berg", Mail: "bo@example.net"}} {
		if _, err := dir.PutUser(u); err != nil {
			t.Fatal(err)
		}
		if err := dir.SetPassword(u.UID, pw); err != nil {
			t.Fatal(err)
		}
	}
	for cn, m := range map[string][]string{"admins": {"anna"}, "ekonomi": {"anna", "bo"}} {
		if _, err := dir.PutGroup(ldap.Group{CN: cn, Members: m}); err != nil {
			t.Fatal(err)
		}
	}
	hash, err := ldap.HashPassword("service-password")
	if err != nil {
		t.Fatal(err)
	}
	ls := ldap.NewLDAPServer(dir, domain, false, log)
	ls.Services = map[string]string{"mail": hash}
	lsrv, err := ls.Server()
	if err != nil {
		t.Fatal(err)
	}
	dirCert, _, _ := issue(outer)
	free, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	_, ldapPort, _ := net.SplitHostPort(free.Addr().String())
	_ = free.Close()
	go func() {
		_ = lsrv.Run("0.0.0.0:"+ldapPort, gldap.WithTLSConfig(&tls.Config{Certificates: []tls.Certificate{dirCert}}))
	}()
	defer func() { _ = lsrv.Stop() }()

	// Everything to others goes to the sink.
	out := newSink(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	base := ldap.BaseDN(domain)
	_, crt, key := issue(host)
	d := Directory{URL: "ldaps://" + outer + ":" + ldapPort, BaseDN: base, BindDN: ldap.ServiceDN(base, "mail")}
	ws, err := Workloads(Settings{Company: "Contoso's", Domain: domain, Host: host, Address: "127.0.0.1", Directory: d,
		DirectoryPassword: "service-password", AdminPassword: "admin-password", DKIMKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		WebmailKey: "123456789012345678901234", CAPEM: caPEM, DirectoryCAPEM: caPEM, CertPEM: crt, KeyPEM: key})
	if err != nil {
		t.Fatal(err)
	}
	ws[0].Ports = append(ws[0].Ports, agentapi.Port{HostIP: "127.0.0.1", Host: 18080, Container: 8080})
	ws[0].Ports[0].Host = 10025
	ws[1].Ports = []agentapi.Port{{HostIP: "127.0.0.1", Host: 18081, Container: 80}}
	rt := &runtime.Containers{DataRoot: t.TempDir()}
	for _, w := range ws {
		if _, err := rt.Apply(ctx, w); err != nil {
			t.Fatalf("%s: %v", w.Name, err)
		}
		defer func() { _ = rt.Remove(context.Background(), w.Name) }()
	}
	defer func() { _ = exec.Command("podman", "network", "rm", "-f", Network).Run() }()
	defer func() {
		if t.Failed() {
			for _, w := range ws {
				b, _ := exec.Command("podman", "logs", "--tail", "400", runtime.Prefix+w.Name).CombinedOutput()
				t.Logf("%s:\n%s", w.Name, b)
			}
		}
	}()

	_, sinkPort, _ := net.SplitHostPort(out.Addr().String())
	port := 0
	for _, c := range sinkPort {
		port = port*10 + int(c-'0')
	}
	auth := weblogin.New(nil, nil, "ec_mail", log)
	s, err := newServer(Config{Domain: domain, Host: host, Server: "http://127.0.0.1:18080", Webmail: "http://127.0.0.1:18081", Directory: d,
		Relay: &Relay{Host: outer, Port: port}}, "admin-password", auth, log)
	if err != nil {
		t.Fatal(err)
	}
	s.retry = time.Second
	s.configure(ctx, []string{"10.0.0.0/8"})
	// Once more, as after a restart.
	if err := s.admin.configure(ctx, s.cfg, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewTLSServer(s.web())
	defer web.Close()
	for {
		r, err := web.Client().Get(web.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusOK {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(string(b))
		}
		time.Sleep(time.Second)
	}

	// From the internet: to a person, a known address and a group, but not
	// to somebody else through the server.
	for _, to := range []string{"anna.akesson@contoso.se", "bo@contoso.se", "ekonomi@contoso.se", "postmaster@contoso.se"} {
		if err := incoming(to); err != nil {
			t.Fatalf("%s: %v", to, err)
		}
	}
	for _, to := range []string{"nobody@contoso.se", "someone@example.net"} {
		if err := incoming(to); err == nil {
			t.Fatalf("mail to %s was accepted", to)
		}
	}

	// Anna in the webmail.
	browser := func(user string) *http.Client {
		jar, _ := cookiejar.New(nil)
		u, _ := url.Parse(web.URL)
		jar.SetCookies(u, []*http.Cookie{{Name: weblogin.CookieName("ec_mail"), Value: auth.StartSession(user), Path: "/", Secure: true}})
		return &http.Client{Jar: jar, Transport: web.Client().Transport, Timeout: time.Minute}
	}
	get := func(c *http.Client, path string) string {
		r, err := c.Get(web.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s %s", path, r.Status, b)
		}
		return string(b)
	}
	token := regexp.MustCompile(`"request_token":"([^"]+)"`)
	// inbox opens the webmail and gets the inbox as the page's script does.
	inbox := func(c *http.Client) string {
		m := token.FindStringSubmatch(get(c, "/?_task=mail"))
		if m == nil {
			t.Fatal("no token in the page")
		}
		req, _ := http.NewRequest(http.MethodGet, web.URL+"/?_task=mail&_action=list&_mbox=INBOX&_remote=1", nil)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("X-Roundcube-Request", m[1])
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	anna := browser("anna")
	page := get(anna, "/?_task=mail")
	if !strings.Contains(page, "Shared Folders") || !strings.Contains(page, "ekonomi") {
		t.Fatalf("no shared mailbox: %s", page)
	}
	if list := inbox(anna); !strings.Contains(list, "Hello anna.akesson@contoso.se") {
		t.Fatalf("the mail is not in the inbox: %s", list)
	}
	// Bo in the same browser does not end up in Anna's mailbox.
	u, _ := url.Parse(web.URL)
	anna.Jar.SetCookies(u, []*http.Cookie{{Name: weblogin.CookieName("ec_mail"), Value: auth.StartSession("bo"), Path: "/", Secure: true}})
	if l := inbox(anna); !strings.Contains(l, "Hello bo@contoso.se") || strings.Contains(l, "Hello anna") {
		t.Fatalf("Bo's inbox: %s", l)
	}

	// Anna writes to a customer. The known address is the sender and the mail is signed.
	anna = browser("anna")
	get(anna, "/?_task=mail")
	compose := get(anna, "/?_task=mail&_action=compose")
	find := func(re string) string {
		m := regexp.MustCompile(re).FindStringSubmatch(compose)
		if m == nil {
			t.Fatalf("%s is missing in %s", re, compose)
		}
		return m[1]
	}
	from := find(`<option value="(\d+)"[^>]*>[^<]*anna\.akesson@contoso\.se`)
	r, err := anna.PostForm(web.URL+"/?_task=mail&_action=send&_remote=1&_framed=1", url.Values{"_token": {find(`"request_token":"([^"]+)"`)}, "_id": {find(`"compose_id":"([^"]+)"`)},
		"_from": {from}, "_to": {"customer@example.org"}, "_subject": {"Offer"}, "_message": {"Hi from Anna"}, "_task": {"mail"}, "_action": {"send"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	select {
	case m := <-out.got:
		if !strings.Contains(m, "DKIM-Signature:") || !strings.Contains(m, "s="+DKIMSelector) || !strings.Contains(m, "anna.akesson@contoso.se") {
			t.Fatalf("sent: %s", m)
		}
	case <-time.After(30 * time.Second):
		q, err := s.admin.queue(ctx)
		t.Fatalf("nothing was sent: %s\nqueue: %+v %v", b, q, err)
	}

	// The conductor sends from noreply, and mail programs sign in with the
	// password from the directory. Nobody can send in somebody else's name.
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	sendAs := func(user, password, from string) error {
		c, err := tls.Dial("tcp", "127.0.0.1:465", &tls.Config{RootCAs: roots, ServerName: host})
		if err != nil {
			return err
		}
		sc, err := smtp.NewClient(c, host)
		if err != nil {
			return err
		}
		defer func() { _ = sc.Close() }()
		if err := sc.Auth(smtp.PlainAuth("", user, password, host)); err != nil {
			return err
		}
		if err := sc.Mail(from); err != nil {
			return err
		}
		if err := sc.Rcpt("customer@example.org"); err != nil {
			return err
		}
		w, err := sc.Data()
		if err != nil {
			return err
		}
		_, _ = io.WriteString(w, "From: "+from+"\r\nTo: customer@example.org\r\nSubject: Hello from "+from+"\r\n\r\nHi\r\n")
		if err := w.Close(); err != nil {
			return err
		}
		select {
		case m := <-out.got:
			if !strings.Contains(m, "Subject: Hello from "+from) || !strings.Contains(m, "DKIM-Signature:") {
				t.Errorf("sent: %s", m)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("the mail from %s did not arrive", from)
		}
		return nil
	}
	sender, err := s.admin.appPassword(ctx, s.cfg.noReply(), "conductor", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sendAs("noreply@contoso.se", sender, "noreply@contoso.se"); err != nil {
		t.Fatal(err)
	}
	if err := sendAs("bo@contoso.se", pw, "bo@contoso.se"); err != nil {
		t.Fatal(err)
	}
	if sendAs("bo@contoso.se", "wrong", "bo@contoso.se") == nil || sendAs("bo@contoso.se", pw, "anna@contoso.se") == nil {
		t.Fatal("wrong password or somebody else's address was accepted")
	}
}

// incoming sends a mail from the internet. The certificate is not checked, as
// between mail servers.
func incoming(to string) error {
	c, err := smtp.Dial("127.0.0.1:10025")
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello("mx.example.org"); err != nil {
		return err
	}
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil { //nolint:gosec // as between mail servers
		return err
	}
	if err := c.Mail("customer@example.org"); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, _ = io.WriteString(w, "From: Customer <customer@example.org>\r\nTo: "+to+"\r\nSubject: Hello "+to+"\r\nMessage-ID: <"+to+"-1@example.org>\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nHi\r\n")
	return w.Close()
}
