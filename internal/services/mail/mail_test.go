package mail

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

func testKey(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
}

func TestRecords(t *testing.T) {
	c := RecordConfig{Domain: "contoso.se", Host: "mail.contoso.se", PublicAddress: "203.0.113.7", DKIMKey: testKey(t)}
	get := func() map[string]Record {
		t.Helper()
		recs, err := Records(c)
		if err != nil || len(recs) != 5 {
			t.Fatalf("%v %v", recs, err)
		}
		out := map[string]Record{}
		for _, r := range recs {
			out[r.Type+" "+r.Name] = r
		}
		return out
	}
	m := get()
	if m["A mail.contoso.se"].Value != "203.0.113.7" || m["MX contoso.se"].ZoneValue() != "10 mail.contoso.se." ||
		m["TXT contoso.se"].Value != "v=spf1 mx -all" || !strings.HasPrefix(m["TXT _dmarc.contoso.se"].Value, "v=DMARC1; ") {
		t.Fatalf("%+v", m)
	}
	// The key is too long for one text in a zone file.
	d := m["TXT ec1._domainkey.contoso.se"]
	parts := strings.Split(strings.Trim(d.ZoneValue(), `"`), `" "`)
	if len(parts) != 2 || len(parts[0]) != 255 || strings.Join(parts, "") != d.Value {
		t.Fatalf("%q", d.ZoneValue())
	}
	// Without the provider's own domain receivers must not refuse for SPF.
	c.Relay = true
	if v := get()["TXT contoso.se"].Value; v != "v=spf1 mx ~all" {
		t.Fatal(v)
	}
	c.SPFInclude = "spf.example.com"
	if v := get()["TXT contoso.se"].Value; v != "v=spf1 mx include:spf.example.com -all" {
		t.Fatal(v)
	}
	c.DKIMKey = "x"
	if _, err := Records(c); err == nil {
		t.Fatal("a bad key was accepted")
	}
}

func TestWorkloads(t *testing.T) {
	s := Settings{Company: `O'Brien \ Co`, Domain: "contoso.se", Host: "mail.contoso.se", Address: "10.20.0.24", Directory: Directory{URL: "ldaps://10.20.0.1:636"},
		DirectoryPassword: "d", AdminPassword: "a", DKIMKey: "k", WebmailKey: strings.Repeat("x", 24), CAPEM: "ca", DirectoryCAPEM: "dca", CertPEM: "c", KeyPEM: "k"}
	ws, err := Workloads(s)
	if err != nil {
		t.Fatal(err)
	}
	// Only the mail port is reached from the internet; the management port is
	// not reached from outside the containers' network at all.
	for _, p := range ws[0].Ports {
		if (p.HostIP == "") != (p.Host == 25) || p.Container == 8080 {
			t.Errorf("port %+v", p)
		}
	}
	if len(ws[1].Ports) != 0 {
		t.Errorf("Roundcube is reached without signing in: %+v", ws[1].Ports)
	}
	if !strings.Contains(ws[1].Files["roundcube.php"], `'O\'Brien \\ Co webmail'`) {
		t.Error(ws[1].Files["roundcube.php"])
	}
	list, err := os.ReadFile("../../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws {
		if !strings.Contains(string(list), w.Image+"\n") {
			t.Errorf("%s is missing in image/avbilder.txt", w.Image)
		}
	}
	s.AdminPassword = ""
	if _, err := Workloads(s); err == nil {
		t.Error("a missing password was accepted")
	}
}

// fakeServer answers JMAP with the objects it has been given.
type fakeServer struct {
	t       *testing.T
	objects map[string][]object
	sets    []string // type and what was done
	users   map[string]bool
	n       int
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u, p, _ := r.BasicAuth()
	if p != "admin" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	f.users[u] = true
	var req struct {
		MethodCalls [][]json.RawMessage `json:"methodCalls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.t.Error(err)
	}
	var method string
	var args struct {
		Create  map[string]object `json:"create"`
		Update  map[string]object `json:"update"`
		Destroy []string          `json:"destroy"`
	}
	_ = json.Unmarshal(req.MethodCalls[0][0], &method)
	_ = json.Unmarshal(req.MethodCalls[0][1], &args)
	typ, op, _ := strings.Cut(method, "/")
	out := object{}
	if op == "get" {
		out["list"] = f.objects[typ]
	} else {
		created := object{}
		for k, o := range args.Create {
			f.n++
			o["id"] = fmt.Sprint("id", f.n)
			if typ == "x:Account" {
				o["emailAddress"] = fmt.Sprint(o["name"], "@contoso.se")
			}
			f.objects[typ] = append(f.objects[typ], o)
			created[k] = object{"id": o["id"], "secret": "app-password"}
			f.sets = append(f.sets, "create "+typ)
		}
		out["created"] = created
		for id, ch := range args.Update {
			for _, o := range f.objects[typ] {
				if o["id"] == id {
					for k, v := range ch {
						o[k] = v
					}
				}
			}
			if id != "singleton" {
				f.sets = append(f.sets, "update "+typ)
			}
		}
		for _, id := range args.Destroy {
			var left []object
			for _, o := range f.objects[typ] {
				if o["id"] != id {
					left = append(left, o)
				}
			}
			f.objects[typ] = left
			f.sets = append(f.sets, "destroy "+typ)
		}
	}
	_ = json.NewEncoder(w).Encode(object{"methodResponses": []any{[]any{method, out, "0"}}})
}

func newFakeServer(t *testing.T) (*fakeServer, *admin) {
	f := &fakeServer{t: t, objects: map[string][]object{"x:Tracer": {{"id": "log", "@type": "Log"}}}, users: map[string]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &admin{url: srv.URL, password: "admin", hc: srv.Client()}
}

func TestConfigure(t *testing.T) {
	f, a := newFakeServer(t)
	c := Config{Domain: "contoso.se", Host: "mail.contoso.se", Directory: Directory{URL: "ldaps://10.20.0.1:636"}}
	if err := a.configure(t.Context(), c, []string{"10.89.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.objects["x:Tracer"]); n != 1 || f.objects["x:Tracer"][0]["@type"] != "Stdout" {
		t.Fatalf("logs: %v", f.objects["x:Tracer"])
	}
	// Once more changes nothing.
	f.sets = nil
	if err := a.configure(t.Context(), c, []string{"10.89.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.sets {
		if s != "create x:Action" {
			t.Errorf("the second time: %s", s)
		}
	}
	// A new address for the directory changes the one there is.
	c.Directory.URL = "ldaps://10.30.0.1:636"
	c.Relay = &Relay{Host: "smtp.example.com", Port: 587, Username: "u"}
	if err := a.configure(t.Context(), c, nil); err != nil {
		t.Fatal(err)
	}
	if d := f.objects["x:Directory"]; len(d) != 1 || d[0]["url"] != c.Directory.URL {
		t.Fatalf("%v", d)
	}
	if r := f.objects["x:MtaRoute"]; len(r) != 1 || r[0]["implicitTls"] != false {
		t.Fatalf("%v", r)
	}

	// A new password replaces the old one, as the person's own account.
	for range 2 {
		if pw, err := a.appPassword(t.Context(), "anna@contoso.se", "webmail", time.Now().Add(time.Hour)); err != nil || pw != "app-password" {
			t.Fatal(pw, err)
		}
	}
	if len(f.objects["x:AppPassword"]) != 1 || !f.users["anna@contoso.se%conductor"] {
		t.Fatalf("%v %v", f.objects["x:AppPassword"], f.users)
	}
	a.password = "wrong"
	if err := a.configure(t.Context(), c, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatal(err)
	}
}

func TestWebmail(t *testing.T) {
	_, a := newFakeServer(t)
	// Roundcube says who it was signed in as and what cookies it got.
	rc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		http.SetCookie(w, &http.Cookie{Name: "roundcube_sessid", Value: u, Path: "/"})
		_, _ = fmt.Fprintf(w, "%s %s %s", u, p, r.Header.Get("Cookie"))
	}))
	defer rc.Close()
	auth := weblogin.New(oidcclient.New(oidcclient.Config{Issuer: "http://127.0.0.1:1"}, http.DefaultClient), nil, "ec_mail", slog.New(slog.DiscardHandler))
	s, err := newServer(Config{Domain: "contoso.se", Server: a.url, Webmail: rc.URL}, "admin", auth, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(s.web())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: srv.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u, _ := url.Parse(srv.URL)
	signIn := func(user string) {
		jar.SetCookies(u, []*http.Cookie{{Name: weblogin.CookieName("ec_mail"), Value: auth.StartSession(user), Path: "/", Secure: true}})
	}
	get := func(path string) (*http.Response, string) {
		t.Helper()
		r, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return r, string(b)
	}

	if r, _ := get("/?_task=mail"); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/login" {
		t.Fatalf("not signed in: %s %v", r.Status, r.Header)
	}
	signIn("anna")
	if r, _ := get("/"); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("before the mail server is ready: %s", r.Status)
	}
	if r, _ := get("/healthz"); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health: %s", r.Status)
	}
	s.configure(t.Context(), nil)
	if r, b := get("/healthz"); r.StatusCode != http.StatusOK {
		t.Fatalf("health: %s %s", r.Status, b)
	}
	if _, b := get("/"); b != "anna@contoso.se app-password " {
		t.Fatalf("%q", b)
	}
	// Roundcube gets its own cookie back, and not the sign-in's.
	if _, b := get("/"); b != "anna@contoso.se app-password roundcube_sessid=anna@contoso.se" {
		t.Fatalf("%q", b)
	}
	// The next person in the same browser does not get Anna's session, and
	// cannot say that they are somebody else.
	signIn("bo")
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.SetBasicAuth("anna@contoso.se", "x")
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if string(b) != "bo@contoso.se app-password " {
		t.Fatalf("%q", b)
	}
	if r, _ := get("/?_task=logout"); r.Header.Get("Location") != "/signed-out" {
		t.Fatalf("sign out: %v", r.Header)
	}
	if r, _ := get("/"); r.Header.Get("Location") != "/login" {
		t.Fatalf("after signing out: %s", r.Status)
	}
}

// The webmail makes one password and uses it until it is a day old.
func TestPasswords(t *testing.T) {
	n := 0
	p := passwords{make: func(context.Context, string) (string, error) { n++; return fmt.Sprint(n), nil }}
	now := time.Now()
	for _, c := range []struct {
		user  string
		after time.Duration
		want  string
	}{{"anna", 0, "1"}, {"anna", time.Hour, "1"}, {"bo", time.Hour, "2"}, {"anna", 25 * time.Hour, "3"}} {
		if got, err := p.get(t.Context(), c.user, now.Add(c.after)); err != nil || got != c.want {
			t.Errorf("%+v: %s %v", c, got, err)
		}
	}
}

func TestReason(t *testing.T) {
	for _, c := range []struct {
		st   map[string]any
		want string
	}{{map[string]any{"@type": "Scheduled"}, ""}, {map[string]any{"@type": "TemporaryFailure", "details": "timeout"}, "timeout"}, {map[string]any{"@type": "X"}, "the delivery failed"}} {
		if got := reason(c.st); got != c.want {
			t.Errorf("%v: %q", c.st, got)
		}
	}
}
