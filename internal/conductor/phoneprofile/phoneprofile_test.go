package phoneprofile

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strconv"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

type fakeDeps struct {
	company Company
	err     error
	ca      []byte
	secrets map[string]string
	devices []vpn.UserDevice
	local   *LocalMail
}

func (f *fakeDeps) Company() (Company, error)             { return f.company, f.err }
func (f *fakeDeps) CompanyCA() ([]byte, error)            { return f.ca, nil }
func (f *fakeDeps) LocalMail() (*LocalMail, error)        { return f.local, nil }
func (f *fakeDeps) SecretValue(n string) string           { return f.secrets[n] }
func (f *fakeDeps) SetSecret(n, v string) (string, error) { f.secrets[n] = v; return v, nil }
func (f *fakeDeps) User(_ context.Context, uid string) (ldap.User, error) {
	if uid == "gone" {
		return ldap.User{}, errors.New("there is no user gone")
	}
	return ldap.User{UID: uid, GivenName: "Åsa", Surname: "Berg", Disabled: uid == "off"}, nil
}
func (f *fakeDeps) Devices(context.Context) ([]vpn.UserDevice, error) { return f.devices, nil }
func (f *fakeDeps) AddDevice(_ context.Context, d vpn.UserDevice) (vpn.UserDeviceResponse, error) {
	d.ID = "id-" + d.PublicKey[:6]
	f.devices = append(f.devices, d)
	k, _ := wgtypes.GeneratePrivateKey()
	return vpn.UserDeviceResponse{ID: d.ID, ComputerResponse: vpn.ComputerResponse{Address: "10.99.0.7", ServerPublicKey: k.PublicKey().String(),
		Endpoint: "vpn.example.com:51820", Routes: []string{"10.99.0.0/22", "10.20.0.0/24"}, DNS: []string{"10.20.0.1"}}}, nil
}
func (f *fakeDeps) RemoveDevice(_ context.Context, id string) error {
	for i, d := range f.devices {
		if d.ID == id {
			f.devices = append(f.devices[:i:i], f.devices[i+1:]...)
			return nil
		}
	}
	return errors.New("no such device")
}

// smtpServer is a small mail server with STARTTLS. login says which sign-in
// it offers; reject makes it refuse the recipient.
type smtpServer struct {
	addr   string
	cert   tls.Certificate
	auth   string
	noTLS  bool
	reject bool
	got    chan string // the received messages
	creds  chan string
}

func newSMTP(t *testing.T, cert tls.Certificate) *smtpServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpServer{addr: l.Addr().String(), cert: cert, auth: "PLAIN", got: make(chan string, 5), creds: make(chan string, 5)}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	say := func(x string) { _, _ = io.WriteString(c, x+"\r\n") }
	line := func() string { l, _ := r.ReadString('\n'); return strings.TrimSpace(l) }
	secure := false
	say("220 test")
	for {
		l := line()
		switch cmd := strings.ToUpper(l); {
		case l == "":
			return
		case strings.HasPrefix(cmd, "EHLO"):
			say("250-test")
			if !secure && !s.noTLS {
				say("250-STARTTLS")
			}
			say("250 AUTH " + s.auth)
		case cmd == "STARTTLS":
			say("220 go")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			c, r, secure = tc, bufio.NewReader(tc), true
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			b, _ := base64.StdEncoding.DecodeString(l[len("AUTH PLAIN "):])
			s.creds <- strings.ReplaceAll(string(b), "\x00", "|")
			say("235 ok")
		case strings.HasPrefix(cmd, "AUTH LOGIN"):
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			u, _ := base64.StdEncoding.DecodeString(line())
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			p, _ := base64.StdEncoding.DecodeString(line())
			s.creds <- "|" + string(u) + "|" + string(p)
			say("235 ok")
		case strings.HasPrefix(cmd, "RCPT") && s.reject:
			say("550 no such mailbox")
		case cmd == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				d, err := r.ReadString('\n')
				if err != nil || d == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(d, "."))
			}
			s.got <- b.String()
			say("250 ok")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func setup(t *testing.T) (*Capability, *fakeDeps, *smtpServer) {
	t.Helper()
	// httptest's certificate is valid for 127.0.0.1.
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	d := &fakeDeps{company: Company{Name: "Berg & Söner <AB>", Domain: "contoso.se", SSID: "Office & guests"}, secrets: map[string]string{},
		ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})}
	c := New(t.TempDir(), d, nil)
	c.TLS = &tls.Config{RootCAs: pool}
	return c, d, newSMTP(t, ts.TLS.Certificates[0])
}

func call(t *testing.T, c *Capability, method, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	c.API().ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(b)))
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (s *smtpServer) settings(password string) map[string]any {
	_, port, _ := net.SplitHostPort(s.addr)
	return map[string]any{"host": "127.0.0.1", "port": json.Number(port), "from": "it@contoso.se", "username": "it", "password": password}
}

func parts(t *testing.T, raw string) (*mail.Message, string, map[string][]byte) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	text, files := "", map[string][]byte{}
	for {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			return m, text, files
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.FileName() == "" {
			b, _ := io.ReadAll(quotedprintable.NewReader(p))
			text = string(b)
			continue
		}
		b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, p))
		if err != nil {
			t.Fatal(err)
		}
		files[p.FileName()] = b
	}
}

func TestEmailIPhoneProfile(t *testing.T) {
	c, d, srv := setup(t)
	if code, out := call(t, c, "PUT", "/api/phones/mail", srv.settings("hunter2")); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	code, out := call(t, c, "POST", "/api/phones/profiles", Request{UID: "asa.berg", Platform: IPhone, To: "asa@example.com"})
	if code != 200 || out["sentTo"] != "asa@example.com" || out["files"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if got := <-srv.creds; got != "|it|hunter2" {
		t.Fatalf("credentials = %q", got)
	}
	m, text, files := parts(t, <-srv.got)
	if from, err := m.Header.AddressList("From"); err != nil || from[0].Name != "Berg & Söner <AB>" || from[0].Address != "it@contoso.se" {
		t.Fatalf("From = %v, %v", from, err)
	}
	for _, want := range []string{"Hi Åsa,", "asa.berg", "Office & guests", "https://id.contoso.se", "Certificate Trust Settings"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q", want)
		}
	}
	prof := files["company-phone.mobileconfig"]
	var chars strings.Builder
	dec := xml.NewDecoder(bytes.NewReader(prof))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("the profile is not valid XML: %v", err)
		}
		if cd, ok := tok.(xml.CharData); ok {
			chars.Write(cd)
		}
	}
	for _, want := range []string{"com.apple.security.root", "com.apple.wifi.managed", "com.wireguard.ios", "Office & guests", "Berg & Söner <AB>",
		"se.contoso.phone.asa.berg", "radius.contoso.se", "Address = 10.99.0.7/32", "AllowedIPs = 10.99.0.0/22, 10.20.0.0/24"} {
		if !strings.Contains(chars.String(), want) {
			t.Errorf("the profile lacks %q", want)
		}
	}
	// The private key in the profile belongs to the device added to the VPN.
	_, rest, _ := strings.Cut(chars.String(), "PrivateKey = ")
	key, err := wgtypes.ParseKey(strings.Fields(rest)[0])
	if err != nil || len(d.devices) != 1 || d.devices[0].PublicKey != key.PublicKey().String() || d.devices[0].User != "asa.berg" {
		t.Fatalf("key %v, devices %+v", err, d.devices)
	}
}

func TestAndroidHandedOverWithoutWifi(t *testing.T) {
	c, d, _ := setup(t)
	d.company.SSID = ""
	res, err := c.Create(context.Background(), Request{UID: "bo", Platform: Android})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 2 || res.Files[0].Name != "company-vpn.conf" || !bytes.Equal(res.Files[1].Data, d.ca) || !strings.HasPrefix(res.QR, "data:image/png") {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.Instructions, "TTLS") || strings.Contains(res.Instructions, "Wi-Fi") {
		t.Fatalf("Wi-Fi in the instructions:\n%s", res.Instructions)
	}
}

// A phone whose profile never arrived must not stay in the VPN.
func TestFailedEmailRemovesTheDevice(t *testing.T) {
	c, d, srv := setup(t)
	req := Request{UID: "asa.berg", Platform: Android, To: "asa@example.com"}
	if code, _ := call(t, c, "POST", "/api/phones/profiles", req); code != 400 || len(d.devices) != 0 {
		t.Fatalf("without a mail server: %d", code)
	}
	srv.reject = true
	call(t, c, "PUT", "/api/phones/mail", srv.settings("x"))
	if code, out := call(t, c, "POST", "/api/phones/profiles", req); code != 502 || !strings.Contains(out["error"].(string), "no such mailbox") {
		t.Fatalf("%d %v", code, out)
	}
	if len(d.devices) != 0 {
		t.Fatalf("left in the VPN: %+v", d.devices)
	}
	for _, r := range []Request{{UID: "off", Platform: IPhone}, {UID: "gone", Platform: IPhone}, {UID: "bo", Platform: "nokia"},
		{UID: "bo", Platform: IPhone, To: "a@b.se\r\nBcc: c@d.se"}, {UID: "bo", Platform: IPhone, To: "Bo <bo@b.se>"}} {
		if _, err := c.Create(context.Background(), r); err == nil || len(d.devices) != 0 {
			t.Errorf("%+v: %v, %+v", r, err, d.devices)
		}
	}
}

func TestMailNeedsEncryption(t *testing.T) {
	c, _, srv := setup(t)
	srv.noTLS = true
	call(t, c, "PUT", "/api/phones/mail", srv.settings("x"))
	if code, out := call(t, c, "POST", "/api/phones/mail/test", map[string]string{"to": "a@b.se"}); code != 502 || !strings.Contains(out["error"].(string), "STARTTLS") {
		t.Fatalf("%d %v", code, out)
	}
	srv.noTLS = false
	c.TLS = nil // the certificate is not trusted
	if code, _ := call(t, c, "POST", "/api/phones/mail/test", map[string]string{"to": "a@b.se"}); code != 502 || len(srv.creds) != 0 {
		t.Fatalf("an untrusted server: %d", code)
	}
}

func TestMailPassword(t *testing.T) {
	c, d, srv := setup(t)
	srv.auth = "LOGIN XOAUTH2"
	call(t, c, "PUT", "/api/phones/mail", srv.settings("secret"))
	// Saved again without a password: the old one is kept, and never shown.
	if code, out := call(t, c, "PUT", "/api/phones/mail", srv.settings("")); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if _, out := call(t, c, "GET", "/api/phones", nil); strings.Contains(string(mustJSON(out)), "secret") || out["mailReady"] != true {
		t.Fatalf("%v", out)
	}
	if code, out := call(t, c, "POST", "/api/phones/mail/test", map[string]string{"to": "a@b.se"}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if got := <-srv.creds; got != "|it|secret" {
		t.Fatalf("credentials = %q", got)
	}
	// Another server does not get the old password.
	other := srv.settings("")
	other["host"] = "smtp.example.com"
	if code, _ := call(t, c, "PUT", "/api/phones/mail", other); code != 400 || d.secrets[passwordSecret] != "secret" {
		t.Fatalf("another server: %d", code)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestDevicesAndDeletedUser(t *testing.T) {
	c, d, _ := setup(t)
	d.devices = []vpn.UserDevice{{ID: "1", User: "anna"}, {ID: "2", User: "bo"}, {ID: "3", User: "anna"}}
	w := httptest.NewRecorder()
	c.API().ServeHTTP(w, httptest.NewRequest("GET", "/api/phones/devices/bo", nil))
	if !strings.Contains(w.Body.String(), `"id":"2"`) || strings.Contains(w.Body.String(), "anna") {
		t.Fatal(w.Body)
	}
	if err := c.RemoveUser(context.Background(), "anna"); err != nil || len(d.devices) != 1 {
		t.Fatalf("%v, %+v", err, d.devices)
	}
	d.err = errors.New("no VPN yet")
	if err := c.RemoveUser(context.Background(), "bo"); err != nil {
		t.Fatal(err)
	}
}

// The company's own mail server is used when no other one is set.
func TestLocalMail(t *testing.T) {
	c, d, srv := setup(t)
	if _, out := call(t, c, "GET", "/api/phones", nil); out["mailReady"] != false || out["localMail"] != false {
		t.Fatalf("%v", out)
	}
	if err := c.TestLocal(t.Context(), "a@b.se"); err == nil {
		t.Fatal("sent without a mail server")
	}
	host, port, _ := net.SplitHostPort(srv.addr)
	n, _ := strconv.Atoi(port)
	// The certificate is for example.com; the address is where it answers.
	d.local = &LocalMail{Settings: MailSettings{Host: "example.com", Port: n, Username: "noreply@contoso.se", From: "noreply@contoso.se"},
		Password: "pw", Address: host, TLS: c.TLS}
	if _, out := call(t, c, "GET", "/api/phones", nil); out["mailReady"] != true || out["localMail"] != true {
		t.Fatalf("%v", out)
	}
	if code, out := call(t, c, "POST", "/api/phones/mail/test", map[string]string{"to": "a@b.se"}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if got := <-srv.creds; got != "|noreply@contoso.se|pw" {
		t.Fatal(got)
	}
	// Another one that is set takes over, but not for the test of our own.
	call(t, c, "PUT", "/api/phones/mail", srv.settings("secret"))
	if _, out := call(t, c, "GET", "/api/phones", nil); out["localMail"] != false {
		t.Fatalf("%v", out)
	}
	if err := c.TestLocal(t.Context(), "a@b.se"); err != nil || <-srv.creds != "|noreply@contoso.se|pw" {
		t.Fatal(err)
	}
}
