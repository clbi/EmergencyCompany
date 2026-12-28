package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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

// realMail is the real mail server with its settings, the real directory and a
// mail server on the internet that gets everything sent to others.
type realMail struct {
	*server
	ctx context.Context
	dir *ldap.Directory
	out *sink
	ca  *pki.CA
	web *httptest.Server
}

const (
	realDomain   = "contoso.se"
	realHost     = "mail." + realDomain
	realPassword = "Correct-horse-12"
)

// startRealMail needs root, podman and the image.
func startRealMail(t *testing.T) *realMail {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "")
	}
	const domain, host, pw, outer = realDomain, realHost, realPassword, "host.containers.internal"
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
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
	ls.Services = map[string]ldap.ServiceAccount{"mail": {PasswordHash: hash}}
	lsrv := ls.Server()
	dirCert, _, _ := issue(outer)
	dirListener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	_, ldapPort, _ := net.SplitHostPort(dirListener.Addr().String())
	go func() {
		_ = lsrv.Serve(tls.NewListener(dirListener, &tls.Config{Certificates: []tls.Certificate{dirCert}}))
	}()
	t.Cleanup(lsrv.Close)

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
	w, err := Workload(Settings{Domain: domain, Host: host, Address: "127.0.0.1", Directory: d,
		DirectoryPassword: "service-password", AdminPassword: "admin-password", DKIMKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		DirectoryCAPEM: caPEM, CertPEM: crt, KeyPEM: key})
	if err != nil {
		t.Fatal(err)
	}
	w.Ports = append(w.Ports, agentapi.Port{HostIP: "127.0.0.1", Host: 18080, Container: 8080})
	w.Ports[0].Host = 10025
	rt := &runtime.Containers{DataRoot: t.TempDir()}
	if _, err := rt.Apply(ctx, w); err != nil {
		t.Fatalf("%s: %v", w.Name, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			b, _ := exec.Command("podman", "logs", "--tail", "400", runtime.Prefix+w.Name).CombinedOutput()
			t.Logf("%s:\n%s", w.Name, b)
		}
		_ = rt.Remove(context.Background(), w.Name)
		_ = exec.Command("podman", "network", "rm", "-f", Network).Run()
	})

	_, sinkPort, _ := net.SplitHostPort(out.Addr().String())
	port := 0
	for _, c := range sinkPort {
		port = port*10 + int(c-'0')
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	reader := &ldapDirectory{cfg: d, password: "service-password", tls: &tls.Config{RootCAs: roots, ServerName: outer}}
	reader.cfg.URL = "ldaps://127.0.0.1:" + ldapPort
	s := newServer(Config{Company: "Contoso", Domain: domain, Host: host, Server: "http://127.0.0.1:18080", Directory: d,
		Relay: &Relay{Host: outer, Port: port}}, "admin-password", reader, nil, log)
	s.retry = time.Second
	s.configure(ctx, []string{"10.0.0.0/8"})
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	// Once more, as after a restart.
	if err := s.admin.configure(ctx, s.cfg, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewTLSServer(s.web())
	t.Cleanup(web.Close)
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
	return &realMail{server: s, ctx: ctx, dir: dir, out: out, ca: ca, web: web}
}

// TestRealMail runs the real mail server against the real directory. It takes
// a minute; run with EC_MAIL_TEST=1.
func TestRealMail(t *testing.T) {
	if os.Getenv("EC_MAIL_TEST") == "" {
		t.Skip("set EC_MAIL_TEST=1 (needs root, podman and the image)")
	}
	s := startRealMail(t)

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
	browser := func(user string) func(method, path string, in, out any) (int, http.Header) {
		c := &http.Cookie{Name: weblogin.CookieName(cookie), Value: s.auth.StartSession(user)}
		return func(method, path string, in, out any) (int, http.Header) {
			t.Helper()
			var body io.Reader
			if b, ok := in.([]byte); ok {
				body = bytes.NewReader(b)
			} else if in != nil {
				b, err := json.Marshal(in)
				if err != nil {
					t.Fatal(err)
				}
				body = bytes.NewReader(b)
			}
			req, _ := http.NewRequest(method, s.web.URL+path, body)
			req.AddCookie(c)
			req.Header.Set("X-Requested-With", "test")
			r, err := s.web.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Body.Close() }()
			b, _ := io.ReadAll(r.Body)
			if p, ok := out.(*string); ok {
				*p = string(b)
			} else if r.StatusCode/100 != 2 {
				t.Logf("%s %s: %s %s", method, path, r.Status, b)
			} else if out != nil {
				if err := json.Unmarshal(b, out); err != nil {
					t.Fatalf("%s: %v in %s", path, err, b)
				}
			}
			return r.StatusCode, r.Header
		}
	}
	must := func(code int, _ http.Header) {
		t.Helper()
		if code/100 != 2 {
			t.Fatalf("the webmail answered %d", code)
		}
	}
	role := func(b Box, r string) Folder {
		t.Helper()
		i := slices.IndexFunc(b.Folders, func(f Folder) bool { return f.Role == r })
		if i < 0 {
			t.Fatalf("no folder for %s in %+v", r, b)
		}
		return b.Folders[i]
	}
	list := func(do func(string, string, any, any) (int, http.Header), b Box, r string) []Email {
		t.Helper()
		var l List
		must(do("GET", "/api/messages?"+url.Values{"account": {b.Account}, "folder": {role(b, r).ID}}.Encode(), nil, &l))
		if l.Total != len(l.Emails) {
			t.Fatalf("%+v", l)
		}
		return l.Emails
	}
	anna, bo := browser("anna"), browser("bo")
	var st, bos State
	must(anna("GET", "/api/state", nil, &st))
	must(bo("GET", "/api/state", nil, &bos))
	if len(st.Boxes) != 3 || st.Boxes[0].Address != "anna.akesson@contoso.se" || st.Boxes[1].Name != "admins" || st.Boxes[2].Name != "ekonomi" || len(bos.Boxes) != 2 {
		t.Fatalf("Anna: %+v\nBo: %+v", st, bos)
	}
	own, ekonomi := st.Boxes[0], st.Boxes[2]
	inbox := list(anna, own, "inbox")
	if len(inbox) != 1 || inbox[0].Subject != "Hello anna.akesson@contoso.se" || inbox[0].Keywords["$seen"] || len(list(anna, ekonomi, "inbox")) != 1 {
		t.Fatalf("%+v", inbox)
	}
	// Bo does not get to Anna's mailbox by asking for it.
	for _, path := range []string{"/api/messages?account=" + own.Account, "/api/message?id=" + inbox[0].ID + "&account=" + own.Account,
		"/body?id=" + inbox[0].ID + "&account=" + own.Account} {
		if code, _ := bo("GET", path, nil, nil); code/100 != 4 {
			t.Fatalf("Bo reads %s: %d", path, code)
		}
	}
	if code, _ := bo("POST", "/api/change", object{"account": own.Account, "ids": []string{inbox[0].ID}, "destroy": true}, nil); code/100 != 4 {
		t.Fatalf("Bo deletes Anna's email: %d", code)
	}

	// Anna answers a customer, with a file and a hidden copy to Bo.
	open := "?account=" + own.Account + "&id=" + inbox[0].ID
	var m Message
	must(anna("GET", "/api/message"+open, nil, &m))
	if !m.Outside || m.Pretends || m.Text == "" || len(m.MessageID) != 1 {
		t.Fatalf("%+v", m)
	}
	var file Attachment
	must(anna("POST", "/api/files?"+url.Values{"account": {own.Account}, "name": {"price list.txt"}, "type": {"text/plain"}}.Encode(), []byte("100 kr"), &file))
	draft := Draft{Account: own.Account, To: "Customer <customer@example.org>", Bcc: "bo@contoso.se", Subject: "Offer", Text: "Hi from Åsa", Files: []Attachment{file}, InReplyTo: m.MessageID}
	var saved, again Saved
	must(anna("POST", "/api/drafts", draft, &saved))
	draft.ID, draft.Files, draft.Text = saved.ID, saved.Files, "Hi from Anna"
	must(anna("POST", "/api/drafts", draft, &again))
	if d := list(anna, own, "drafts"); len(d) != 1 || d[0].ID != again.ID {
		t.Fatalf("the earlier version of the draft is still there: %+v", d)
	}
	if code, _ := bo("POST", "/api/send", object{"account": own.Account, "id": again.ID}, nil); code/100 != 4 {
		t.Fatalf("Bo sends Anna's draft: %d", code)
	}
	send := object{"account": own.Account, "id": again.ID, "answers": object{"account": own.Account, "id": m.ID}}
	must(anna("POST", "/api/send", send, nil))
	if code, _ := anna("POST", "/api/send", send, nil); code != http.StatusBadRequest {
		t.Fatalf("the same draft was sent twice: %d", code)
	}
	select {
	case got := <-s.out.got:
		for _, want := range []string{"DKIM-Signature:", "s=" + DKIMSelector, "anna.akesson@contoso.se", "Hi from Anna", "100 kr", "In-Reply-To: <" + m.MessageID[0]} {
			if !strings.Contains(got, want) {
				t.Errorf("%q is missing in what was sent", want)
			}
		}
		if strings.Contains(got, "bo@contoso.se") {
			t.Error("the customer sees the hidden copy")
		}
		if strings.Contains(got, ".anna@contoso.se") {
			t.Error("the customer sees the name of the mailbox")
		}
		if t.Failed() {
			t.Fatalf("sent: %s", got)
		}
	case <-time.After(30 * time.Second):
		q, err := s.admin.queue(s.ctx)
		t.Fatalf("nothing was sent. Queue: %+v %v", q, err)
	}
	if sent := list(anna, own, "sent"); len(sent) != 1 || len(list(anna, own, "drafts")) != 0 || !list(anna, own, "inbox")[0].Keywords["$answered"] {
		t.Fatalf("after sending: %+v", sent)
	}
	for end := time.Now().Add(20 * time.Second); len(list(bo, bos.Boxes[0], "inbox")) != 2; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("Bo did not get the hidden copy")
		}
	}

	// Bo writes from the group's address, and Anna sees that he has.
	must(bo("POST", "/api/drafts", Draft{Account: ekonomi.Account, To: "anna@contoso.se", Subject: "From all of us"}, &saved))
	must(bo("POST", "/api/send", object{"account": ekonomi.Account, "id": saved.ID}, nil))
	if sent := list(anna, ekonomi, "sent"); len(sent) != 1 || sent[0].From[0].Email != "ekonomi@contoso.se" {
		t.Fatalf("the group's sent emails: %+v", sent)
	}

	// Folders, moving, searching and signatures.
	var made struct{ ID string }
	must(anna("POST", "/api/folders", object{"account": own.Account, "name": "Kunder"}, &made))
	must(anna("POST", "/api/change", object{"account": own.Account, "ids": []string{m.ID}, "folder": made.ID, "seen": true}, nil))
	if code, _ := anna("DELETE", "/api/folders?account="+own.Account+"&id="+made.ID, nil, nil); code != http.StatusConflict {
		t.Fatalf("a folder with an email in it was deleted: %d", code)
	}
	if code, _ := anna("DELETE", "/api/folders?account="+own.Account+"&id="+role(own, "inbox").ID, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("the inbox was deleted: %d", code)
	}
	var found List
	for end := time.Now().Add(20 * time.Second); found.Total != 1; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the search does not find it: %+v", found)
		}
		must(anna("GET", "/api/messages?search=customer%40example.org+hello&account="+own.Account, nil, &found))
	}
	must(anna("POST", "/api/change", object{"account": own.Account, "ids": []string{m.ID, "gone"}, "folder": role(own, "trash").ID}, nil))
	must(anna("POST", "/api/empty", object{"account": own.Account, "folder": role(own, "trash").ID}, nil))
	must(anna("DELETE", "/api/folders?account="+own.Account+"&id="+made.ID, nil, nil))
	if code, _ := anna("GET", "/api/message"+open, nil, nil); code != http.StatusNotFound {
		t.Fatalf("an email that is deleted for good: %d", code)
	}
	must(anna("PUT", "/api/signature", object{"account": own.Account, "text": "Anna\nContoso"}, nil))
	must(anna("GET", "/api/state", nil, &st))
	if st.Boxes[0].Signature != "Anna\nContoso" {
		t.Fatalf("%+v", st.Boxes[0])
	}

	// Bo leaves the group, and is then disabled.
	if _, err := s.dir.PutGroup(ldap.Group{CN: "ekonomi", Members: []string{"anna"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	must(bo("GET", "/api/state", nil, &bos))
	if len(bos.Boxes) != 1 {
		t.Fatalf("Bo still has the group's mailbox: %+v", bos)
	}
	if code, _ := bo("POST", "/api/drafts", Draft{Account: ekonomi.Account, To: "anna@contoso.se"}, nil); code != http.StatusBadRequest {
		t.Fatalf("Bo writes from the group after leaving it: %d", code)
	}

	// The conductor sends from noreply, and mail programs sign in with the
	// password from the directory. Nobody can send in somebody else's name.
	roots := x509.NewCertPool()
	roots.AddCert(s.ca.Cert)
	sendAs := func(user, password, from string) error {
		c, err := tls.Dial("tcp", "127.0.0.1:465", &tls.Config{RootCAs: roots, ServerName: realHost})
		if err != nil {
			return err
		}
		sc, err := smtp.NewClient(c, realHost)
		if err != nil {
			return err
		}
		defer func() { _ = sc.Close() }()
		if err := sc.Auth(smtp.PlainAuth("", user, password, realHost)); err != nil {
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
		case m := <-s.out.got:
			if !strings.Contains(m, "Subject: Hello from "+from) || !strings.Contains(m, "DKIM-Signature:") {
				t.Errorf("sent: %s", m)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("the mail from %s did not arrive", from)
		}
		return nil
	}
	sender, err := s.admin.appPassword(s.ctx, s.cfg.noReply(), "conductor", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sendAs("noreply@contoso.se", sender, "noreply@contoso.se"); err != nil {
		t.Fatal(err)
	}
	if err := sendAs("bo@contoso.se", realPassword, "bo@contoso.se"); err != nil {
		t.Fatal(err)
	}
	if sendAs("bo@contoso.se", "wrong", "bo@contoso.se") == nil || sendAs("bo@contoso.se", realPassword, "anna@contoso.se") == nil {
		t.Fatal("wrong password or somebody else's address was accepted")
	}
}

// TestRealReusedNames gives the names of a person and a group that are gone to
// new ones, which must not get the earlier emails.
func TestRealReusedNames(t *testing.T) {
	if os.Getenv("EC_MAIL_TEST") == "" {
		t.Skip("set EC_MAIL_TEST=1 (needs root, podman and the image)")
	}
	s := startRealMail(t)
	deliver := func(to ...string) {
		t.Helper()
		for _, a := range to {
			if err := incoming(a); err != nil {
				t.Fatalf("%s: %v", a, err)
			}
		}
	}
	// inboxes are how many emails there are in the inboxes a person sees in the webmail.
	inboxes := func(uid string) map[string]int {
		t.Helper()
		if err := s.sync(); err != nil {
			t.Fatal(err)
		}
		p, ok := s.person(uid)
		if !ok {
			t.Fatalf("%s is not in the directory", uid)
		}
		r := httptest.NewRequest("GET", "/", nil).WithContext(s.ctx)
		boxes, err := s.boxes(r, p)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, b := range boxes {
			var got struct{ List []Folder }
			if err := s.get(r, p, "Mailbox/get", object{"accountId": b.Account, "ids": nil}, &got); err != nil {
				t.Fatal(err)
			}
			for _, f := range got.List {
				if f.Role == "inbox" {
					out[b.Address] = f.Total
				}
			}
		}
		return out
	}
	want := func(what string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	deliver("anna@contoso.se", "anna.akesson@contoso.se", "ekonomi@contoso.se")
	want("the first Anna", inboxes("anna"), map[string]int{"anna.akesson@contoso.se": 2, "ekonomi@contoso.se": 1, "admins@contoso.se": 0})
	want("the first Anna in a mail program", s.imapInbox(t, "anna@contoso.se", realPassword), 2)

	// Both are removed. Nobody gets their emails.
	must(s.dir.DeleteUser("anna"))
	must(s.dir.DeleteGroup("ekonomi"))
	must(s.sync())
	for _, a := range []string{"anna@contoso.se", "anna.akesson@contoso.se", "ekonomi@contoso.se"} {
		if incoming(a) == nil {
			t.Errorf("email to %s is accepted when it is gone", a)
		}
	}

	// A new person and a new group with the same names and addresses.
	const password = "Another-horse-34"
	_, err := s.dir.PutUser(ldap.User{UID: "anna", GivenName: "Anna", Surname: "Åkesson", Mail: "anna.akesson@contoso.se"})
	must(err)
	must(s.dir.SetPassword("anna", password))
	_, err = s.dir.PutGroup(ldap.Group{CN: "ekonomi", Members: []string{"anna"}})
	must(err)
	want("the new Anna in a mail program", s.imapInbox(t, "anna@contoso.se", password), 0)
	want("the new Anna", inboxes("anna"), map[string]int{"anna.akesson@contoso.se": 0, "ekonomi@contoso.se": 0})
	deliver("anna@contoso.se", "anna.akesson@contoso.se", "ekonomi@contoso.se")
	want("the new Anna's own emails", inboxes("anna"), map[string]int{"anna.akesson@contoso.se": 2, "ekonomi@contoso.se": 1})
	want("the new Anna's own emails in a mail program", s.imapInbox(t, "anna.akesson@contoso.se", password), 2)

	// Somebody else gets the address, but not the user name.
	must(s.dir.DeleteUser("anna"))
	_, err = s.dir.PutUser(ldap.User{UID: "annaa", GivenName: "Anna", Surname: "Åkesson", Mail: "anna.akesson@contoso.se"})
	must(err)
	must(s.dir.SetPassword("annaa", password))
	want("another user name with the same address", inboxes("annaa"), map[string]int{"anna.akesson@contoso.se": 0})
	deliver("annaa@contoso.se", "anna.akesson@contoso.se")
	want("the emails to the address", inboxes("annaa"), map[string]int{"anna.akesson@contoso.se": 2})

	// The emails of those who are gone are still there.
	accounts, err := s.admin.accounts(s.ctx)
	must(err)
	kept := map[any]bool{}
	for _, a := range accounts {
		size, _ := a["usedDiskQuota"].(float64)
		kept[a["emailAddress"]] = size > 0
	}
	for _, m := range []string{"10000.anna@contoso.se", "20001.ekonomi@contoso.se", "10002.anna@contoso.se"} {
		if !kept[m] {
			t.Errorf("the emails in %s are gone: %v", m, kept)
		}
	}
}

// imapInbox signs in as a mail program does and gives the number of emails in the inbox.
func (s *realMail) imapInbox(t *testing.T, user, password string) int {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(s.ca.Cert)
	c, err := tls.Dial("tcp", "127.0.0.1:993", &tls.Config{RootCAs: roots, ServerName: realHost})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.WriteString(c, "a LOGIN \""+user+"\" \""+password+"\"\r\nb SELECT INBOX\r\n")
	n := -1
	lines := bufio.NewScanner(c)
	for lines.Scan() {
		l := lines.Text()
		if x, ok := strings.CutSuffix(strings.TrimPrefix(l, "* "), " EXISTS"); ok {
			n, _ = strconv.Atoi(x)
		}
		if strings.HasPrefix(l, "a NO") || strings.HasPrefix(l, "b ") {
			if !strings.HasPrefix(l, "b OK") {
				t.Errorf("%s in a mail program: %s", user, l)
			}
			return n
		}
	}
	t.Fatalf("the mail server closed the connection: %v", lines.Err())
	return n
}

// incoming sends a mail from the internet. The certificate is not checked, as
// between mail servers.
func incoming(to string) error {
	// The mail server takes five connections a second from the same place.
	time.Sleep(250 * time.Millisecond)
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
	_, _ = io.WriteString(w, "From: Customer <customer@example.org>\r\nTo: "+to+"\r\nSubject: Hello "+to+"\r\nMessage-ID: <"+strconv.FormatInt(time.Now().UnixNano(), 36)+"@example.org>\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nHi\r\n")
	return w.Close()
}
