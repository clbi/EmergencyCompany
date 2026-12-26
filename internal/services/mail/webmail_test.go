package mail

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

type fakeDirectory struct {
	staff
	err error
}

func (d *fakeDirectory) Read() (*staff, error) {
	st := staff{people: map[string]person{}, groups: d.groups, addresses: d.addresses}
	for k, v := range d.people {
		st.people[k] = v
	}
	return &st, d.err
}

// jmapServer answers each method with what it has been given.
type jmapServer struct {
	t       *testing.T
	answers map[string]string
	users   []string // who asked, apart from the settings
	set     []string // the changes to accounts
	file    string
}

func (j *jmapServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if u, _, _ := r.BasicAuth(); u != AdminUser {
		j.users = append(j.users, u)
	}
	if strings.HasPrefix(r.URL.Path, "/jmap/download/") {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, j.file)
		return
	}
	var req struct {
		MethodCalls [][]json.RawMessage `json:"methodCalls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		j.t.Error(err)
	}
	var out []any
	for _, c := range req.MethodCalls {
		var m string
		_ = json.Unmarshal(c[0], &m)
		if m == "x:Account/set" {
			j.set = append(j.set, string(c[1]))
		}
		a := j.answers[m]
		if a == "" && strings.HasPrefix(m, "x:") {
			a = `{"created": {"new": {"id": "x"}}}`
		}
		out = append(out, []any{m, json.RawMessage(a), c[2]})
	}
	_ = json.NewEncoder(w).Encode(object{"methodResponses": out})
}

func newTestWebmail(t *testing.T) (*server, *jmapServer, *fakeDirectory, func(user, method, path, body string) (*http.Response, string)) {
	t.Helper()
	j := &jmapServer{t: t, answers: map[string]string{}}
	back := httptest.NewServer(j)
	t.Cleanup(back.Close)
	d := &fakeDirectory{staff: staff{people: map[string]person{
		"anna": {uid: "anna", name: "Anna Åkesson", mailbox: "1.anna@contoso.se", addresses: []string{"anna.akesson@contoso.se", "anna@contoso.se"}, number: 1},
		"bo":   {uid: "bo", name: "Bo Berg", mailbox: "2.bo@contoso.se", addresses: []string{"bo@contoso.se"}, number: 2},
	}}}
	s := newServer(Config{Company: "Contoso", Domain: "contoso.se", Server: back.URL}, "admin", d, oidcclient.New(oidcclient.Config{Issuer: "http://127.0.0.1:1"}, http.DefaultClient), nil)
	s.ready, s.problem = true, ""
	h := s.web()
	cookies := map[string]string{}
	return s, j, d, func(user, method, path, body string) (*http.Response, string) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if user != "" {
			if cookies[user] == "" {
				cookies[user] = s.auth.StartSession(user)
			}
			r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: cookies[user]})
		}
		if method != http.MethodGet {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result(), w.Body.String()
	}
}

func TestSignIn(t *testing.T) {
	s, _, d, do := newTestWebmail(t)
	if r, _ := do("", "GET", "/healthz", ""); r.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("healthy before the directory has been read: %s", r.Status)
	}
	for path, want := range map[string]int{"/": http.StatusFound, "/body?id=x&account=y": http.StatusFound, "/attachment?blob=x&account=y": http.StatusFound,
		"/api/state": http.StatusUnauthorized, "/api/people": http.StatusUnauthorized} {
		if r, _ := do("", "GET", path, ""); r.StatusCode != want {
			t.Errorf("%s without signing in: %s", path, r.Status)
		}
	}
	if r, b := do("anna", "GET", "/api/people", ""); r.StatusCode != http.StatusOK || !strings.Contains(b, "bo@contoso.se") {
		t.Fatalf("%s %s", r.Status, b)
	}
	if r, _ := do("", "GET", "/healthz", ""); r.StatusCode != http.StatusOK {
		t.Errorf("health: %s", r.Status)
	}
	do("bo", "GET", "/api/people", "")
	// Bo is disabled, and there is a new Anna with the same user name.
	delete(d.people, "bo")
	a := d.people["anna"]
	a.number = 3
	d.people["anna"] = a
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"anna", "bo"} {
		if r, _ := do(u, "GET", "/api/people", ""); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s is still signed in: %s", u, r.Status)
		}
	}
	s.auth.StartSession("bo")
	for _, v := range s.sessions.m {
		if v.uid == "bo" {
			t.Error("a disabled person signed in")
		}
	}
	// A new company has nobody yet, but everyone does not disappear at once.
	d.people = nil
	if err := s.sync(); err == nil {
		t.Error("an empty directory was accepted")
	}
	s.people.Store(nil)
	if err := s.sync(); err != nil {
		t.Error(err)
	}
}

func TestBody(t *testing.T) {
	_, j, _, do := newTestWebmail(t)
	j.file = "\x89PNG\r\n\x1a\n0000"
	j.answers["Email/get"] = `{"list":[{"id":"m","subject":"Hi","from":[{"name":"bo  berg","email":"boss@example.org"}],"receivedAt":"2026-12-22T10:00:00Z",
		"textBody":[{"partId":"1","type":"text/html"}],"htmlBody":[{"partId":"1","type":"text/html","blobId":"b1"}],
		"attachments":[{"blobId":"b2","type":"image/png","cid":"logo","name":"logo.png","size":12},{"blobId":"b3","type":"text/html","name":"in\u202evoice.html","size":5}],
		"bodyValues":{"1":{"value":"<p>Hello</p><script>x()</script><img src='cid:logo'><img src='https://x.example/a.gif'>"}}}]}`
	r, b := do("anna", "GET", "/body?account=a&id=m", "")
	policy := r.Header.Get("Content-Security-Policy")
	if r.StatusCode != http.StatusOK || !strings.Contains(b, "<p>Hello</p>") || strings.Contains(b, "script") || !strings.Contains(b, `src="data:image/png;base64,`) || strings.Contains(b, "x.example") {
		t.Errorf("%s %s", r.Status, b)
	}
	if !strings.Contains(policy, "default-src 'none'") || !strings.Contains(policy, "sandbox") || strings.Contains(policy, "allow-same-origin") || strings.Contains(policy, "allow-scripts") || strings.Contains(policy, "http") {
		t.Errorf("policy: %s", policy)
	}
	if r, b = do("anna", "GET", "/body?account=a&id=m&pictures", ""); !strings.Contains(b, "https://x.example/a.gif") || !strings.Contains(r.Header.Get("Content-Security-Policy"), "img-src data: http: https:;") {
		t.Errorf("with pictures: %v %s", r.Header, b)
	}
	if slices.ContainsFunc(j.users, func(u string) bool { return u != "1.anna@contoso.se%conductor" }) {
		t.Errorf("asked the mail server as %v", j.users)
	}

	// The same picture many times does not fill the memory.
	page, small := j.answers["Email/get"], j.file
	j.file += strings.Repeat("0", 1<<20)
	j.answers["Email/get"] = strings.ReplaceAll(page, "<img src='cid:logo'>", strings.Repeat("<img src='cid:logo'>", 1000))
	if _, b = do("anna", "GET", "/body?account=a&id=m", ""); len(b) > 2*maxPictures {
		t.Errorf("the page became %d bytes", len(b))
	}
	j.answers["Email/get"], j.file = page, small

	var m Message
	_, b = do("anna", "GET", "/api/message?account=a&id=m", "")
	if err := json.Unmarshal([]byte(b), &m); err != nil {
		t.Fatal(err)
	}
	if !m.Remote || !m.Outside || !m.Pretends || m.Text != "Hello" || len(m.Files) != 1 || m.Files[0].Name != "invoice.html" {
		t.Errorf("%+v", m)
	}
	// A file is not a page, whatever it contains and is asked for as.
	j.file = "<script>x()</script>"
	r, _ = do("anna", "GET", "/attachment?account=a&blob=b3&name=a.html&show", "")
	if h := r.Header; h.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("%v", h)
	}
	j.file = "GIF89a"
	if r, _ = do("anna", "GET", "/attachment?account=a&blob=b3&name=a.gif&show", ""); r.Header.Get("Content-Type") != "image/gif" {
		t.Errorf("%v", r.Header)
	}
	for _, path := range []string{"/attachment?account=a&blob=../../x", "/attachment?account=a%2f..&blob=b3"} {
		if r, _ = do("anna", "GET", path, ""); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %s", path, r.Status)
		}
	}
	// A refusal is told in plain words.
	j.answers["Email/set"] = `{"notUpdated":{"m":{"type":"overQuota"}}}`
	if r, b = do("anna", "POST", "/api/change", `{"account":"a","ids":["m"],"seen":true}`); r.StatusCode != http.StatusConflict || !strings.Contains(b, "The mailbox is full") {
		t.Errorf("%s %s", r.Status, b)
	}
	// An email that someone else has deleted needs nothing more.
	j.answers["Email/set"] = `{"notUpdated":{"m":{"type":"notFound"}}}`
	if r, b = do("anna", "POST", "/api/change", `{"account":"a","ids":["m"],"seen":true}`); r.StatusCode != http.StatusOK {
		t.Errorf("%s %s", r.Status, b)
	}
}

func TestParseAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " , ": "", "bo@example.org": "bo@example.org", "Bo Berg <bo@example.org>, a@b.se,": "Bo Berg bo@example.org|a@b.se",
		"a@b.se; c@d.se": "a@b.se|c@d.se", `"Berg; Bo" <bo@example.org>, x@y.se`: "Berg; Bo bo@example.org|x@y.se", "info@räksmörgås.se": "info@xn--rksmrgs-5wao1o.se",
		"Bo <bo@example.org>\r\nBcc: x@y.se": "error", "bo": "error", "bo@localhost": "error", "Bo Berg": "error",
	} {
		as, err := parseAddresses(in)
		var got []string
		for _, a := range as {
			got = append(got, strings.TrimSpace(a.Name+" "+a.Email))
		}
		if g := strings.Join(got, "|"); (err != nil) != (want == "error") || err == nil && g != want {
			t.Errorf("%q: %q %v", in, g, err)
		}
	}
}

func TestNamesAndTypes(t *testing.T) {
	for in, want := range map[string]string{"a/b\\c.txt": "a_b_c.txt", "..\x00.exe": "exe", "": "attachment", "räkning 1.pdf": "räkning 1.pdf", "cod\u202egpj.exe": "codgpj.exe"} {
		if got := fileName(in, ""); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"text/plain": "text/plain", "Application/PDF": "application/pdf", "": "application/octet-stream", "multipart/mixed": "application/octet-stream",
		"message/partial": "application/octet-stream", "text/plain\r\nX: y": "application/octet-stream", "text/plain; charset=x": "application/octet-stream"} {
		if got := contentType(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := messageIDs([]string{"a@b", "", "a b", "x>\r\nBcc: y", "c@d"}); !slices.Equal(got, []string{"a@b", "c@d"}) {
		t.Errorf("%q", got)
	}
}

// Someone who is gone does not keep the address, but the mailbox is left alone.
func TestSetAddresses(t *testing.T) {
	s, j, d, _ := newTestWebmail(t)
	alias := func(names ...string) string {
		b, _ := json.Marshal(addressList(names, "d"))
		return string(b)
	}
	d.addresses = map[string][]string{"3.anna@contoso.se": {"anna.berg@contoso.se", "anna@contoso.se"}, "2.bo@contoso.se": {"bo@contoso.se"}}
	accounts := func(first, third string) string {
		return `{"list": [
			{"id": "n", "emailAddress": "noreply@contoso.se", "domainId": "d", "aliases": {"0": {"name": "kept"}}},
			{"id": "a", "emailAddress": "1.anna@contoso.se", "domainId": "d", "aliases": ` + first + `},
			{"id": "b", "emailAddress": "2.bo@contoso.se", "domainId": "d", "aliases": ` + alias("bo") + `},
			{"id": "c", "emailAddress": "3.anna@contoso.se", "domainId": "d", "aliases": ` + third + `}]}`
	}
	j.answers["x:Account/get"] = accounts(alias("anna"), alias("old", "anna.berg"))
	if err := s.sync(); err != nil {
		t.Fatal(err)
	}
	want := []string{`{"update":{"a":{"aliases":{}},"c":{"aliases":` + alias("anna.berg") + `}}}`,
		`{"update":{"c":{"aliases":` + alias("anna.berg", "anna") + `}}}`}
	if !slices.Equal(j.set, want) {
		t.Errorf("changes:\n%s\nwant:\n%s", strings.Join(j.set, "\n"), strings.Join(want, "\n"))
	}
	j.set, j.answers["x:Account/get"] = nil, accounts("{}", alias("anna", "anna.berg"))
	if err := s.sync(); err != nil || len(j.set) != 0 {
		t.Errorf("changed what is right: %v %v", j.set, err)
	}
}
