package mail

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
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

func TestWorkload(t *testing.T) {
	s := Settings{Domain: "contoso.se", Host: "mail.contoso.se", Address: "10.20.0.24", Directory: Directory{URL: "ldaps://10.20.0.1:636"},
		DirectoryPassword: "d", AdminPassword: "a", DKIMKey: "k", DirectoryCAPEM: "dca", CertPEM: "c", KeyPEM: "k"}
	w, err := Workload(s)
	if err != nil {
		t.Fatal(err)
	}
	// Only the mail port is reached from the internet; the management port is
	// not reached from outside the containers' network at all.
	for _, p := range w.Ports {
		if (p.HostIP == "") != (p.Host == 25) || p.Container == 8080 {
			t.Errorf("port %+v", p)
		}
	}
	list, err := os.ReadFile("../../../image/avbilder.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(list), w.Image+"\n") {
		t.Errorf("%s is missing in image/avbilder.txt", w.Image)
	}
	s.AdminPassword = ""
	if _, err := Workload(s); err == nil {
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
	out := make([]any, len(req.MethodCalls))
	for i, c := range req.MethodCalls {
		var method string
		_ = json.Unmarshal(c[0], &method)
		out[i] = []any{method, f.do(method, c[1]), c[2]}
	}
	_ = json.NewEncoder(w).Encode(object{"methodResponses": out})
}

func (f *fakeServer) do(method string, raw json.RawMessage) object {
	var args struct {
		Create  map[string]object `json:"create"`
		Update  map[string]object `json:"update"`
		Destroy []string          `json:"destroy"`
	}
	_ = json.Unmarshal(raw, &args)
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
	return out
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
