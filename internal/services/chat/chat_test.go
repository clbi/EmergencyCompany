package chat

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

type fakeDirectory struct {
	mu     sync.Mutex
	people []Person
	groups []Group
	err    error
}

func (d *fakeDirectory) Read() ([]Person, []Group, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.people), slices.Clone(d.groups), d.err
}

func (d *fakeDirectory) change(fn func(d *fakeDirectory)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn(d)
}

func testPeople() *fakeDirectory {
	return &fakeDirectory{people: []Person{
		{UID: "admin", Name: "Ada Min", Admin: true, Active: true, Number: 1},
		{UID: "anna", Name: "Anna Berg", Title: "Finance manager", Active: true, Number: 2},
		{UID: "bo", Name: "Bo Ek", Active: true, Number: 3},
		{UID: "cia", Name: "Cia Dahl", Active: true, Number: 4},
	}, groups: []Group{{Name: "admins", Members: []string{"admin"}}, {Name: "finance", Members: []string{"anna", "bo"}}}}
}

type env struct {
	t    *testing.T
	s    *server
	h    http.Handler
	dir  *fakeDirectory
	path string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: testPeople(), path: filepath.Join(t.TempDir(), "chat.db")}
	e.start()
	return e
}

func (e *env) start() {
	e.t.Helper()
	st, err := openStore(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = st.Close() })
	e.s = newServer("Contoso & Co", st, e.dir, nil, nil)
	e.h = e.s.handler()
	e.sync()
}

func (e *env) sync() {
	e.t.Helper()
	if err := e.s.sync(); err != nil {
		e.t.Fatal(err)
	}
}

// user is a signed-in person.
type user struct {
	e      *env
	cookie string
}

func (e *env) user(uid string) user { return user{e, e.s.auth.StartSession(uid)} }

// do sends a request and reads the answer into out, if it is given.
func (u user) do(method, path string, in, out any) int {
	u.e.t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		u.e.t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: u.cookie})
	w := httptest.NewRecorder()
	u.e.h.ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			u.e.t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code
}

type obj = map[string]any

func (u user) want(code int, method, path string, in, out any) {
	u.e.t.Helper()
	if got := u.do(method, path, in, out); got != code {
		u.e.t.Fatalf("%s %s: %d, want %d", method, path, got, code)
	}
}

func (u user) state() State {
	u.e.t.Helper()
	var s State
	u.want(200, "GET", "/api/state", nil, &s)
	return s
}

// channel finds a channel in the person's list by kind and name.
func (u user) channel(kind, name string) *Channel {
	u.e.t.Helper()
	for _, c := range u.state().Channels {
		if c.Kind == kind && c.Name == name {
			return &c
		}
	}
	return nil
}

func (u user) post(id int64, text string) Message {
	u.e.t.Helper()
	var m Message
	u.want(200, "POST", fmt.Sprintf("/api/channels/%d/messages", id), obj{"text": text}, &m)
	return m
}

func (u user) texts(id int64) []string {
	u.e.t.Helper()
	var p Page
	u.want(200, "GET", fmt.Sprintf("/api/channels/%d/messages", id), nil, &p)
	out := []string{}
	for _, m := range p.Messages {
		out = append(out, m.Author+": "+m.Text)
	}
	return out
}

func TestNeedsSignIn(t *testing.T) {
	e := newEnv(t)
	nobody := user{e, "invalid"}
	id := e.user("anna").channel(kindAll, "Everyone").ID
	for _, c := range [][2]string{
		{"GET", "/api/state"}, {"GET", "/api/events"}, {"POST", "/api/channels"}, {"POST", "/api/direct"},
		{"GET", fmt.Sprintf("/api/channels/%d/messages", id)}, {"POST", fmt.Sprintf("/api/channels/%d/messages", id)},
		{"PUT", "/api/messages/1"}, {"DELETE", "/api/messages/1"},
	} {
		nobody.want(http.StatusUnauthorized, c[0], c[1], obj{"text": "x"}, nil)
	}
	r := httptest.NewRequest("GET", "/people/bo", nil)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/login?next=%2Fpeople%2Fbo" {
		t.Errorf("the page without sign-in: %d %s", w.Code, w.Header().Get("Location"))
	}
	// A request from another site is refused, also with the cookie.
	r = httptest.NewRequest("POST", "/api/direct", strings.NewReader(`{"members":["bo"]}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: e.user("anna").cookie})
	w = httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("from another site: %d", w.Code)
	}
}

func TestPageAndAssets(t *testing.T) {
	e := newEnv(t)
	get := func(path string) (int, string, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: e.user("anna").cookie})
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("Content-Type"), w.Body.String()
	}
	for _, p := range []string{"/", "/channels/1", "/people/bo"} {
		if code, _, body := get(p); code != 200 || !strings.Contains(body, "Contoso &amp; Co") {
			t.Errorf("%s: %d", p, code)
		}
	}
	for p, want := range map[string]string{"/static/chat.js": "javascript", "/static/dom.js": "javascript", "/static/format.js": "javascript", "/static/files.js": "javascript", "/static/search.js": "javascript", "/static/chat.css": "css"} {
		if code, ct, _ := get(p); code != 200 || !strings.Contains(ct, want) {
			t.Errorf("%s: %d %s", p, code, ct)
		}
	}
	for _, p := range []string{"/static/chat.html", "/static/..%2fweb.go", "/static/nothing.js"} {
		if code, _, _ := get(p); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
}

func TestChannelsFollowTheDirectory(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia, admin := e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")
	finance := anna.channel(kindGroup, "finance")
	if finance == nil || !finance.CanWrite || finance.CanManage || !slices.Equal(finance.Members, []string{"anna", "bo"}) {
		t.Fatalf("%+v", finance)
	}
	// Neither others nor administrators see a group they are not in.
	for _, u := range []user{cia, admin} {
		if u.channel(kindGroup, "finance") != nil {
			t.Error("someone outside the group sees its channel")
		}
		u.want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", finance.ID), nil, nil)
		u.want(404, "POST", fmt.Sprintf("/api/channels/%d/messages", finance.ID), obj{"text": "x"}, nil)
		u.want(404, "POST", fmt.Sprintf("/api/channels/%d/members", finance.ID), obj{"members": []string{"cia"}}, nil)
	}
	anna.want(403, "POST", fmt.Sprintf("/api/channels/%d/members", finance.ID), obj{"members": []string{"cia"}}, nil)
	bo.want(403, "DELETE", fmt.Sprintf("/api/channels/%d/members/bo", finance.ID), nil, nil)
	anna.post(finance.ID, "the budget")

	e.dir.change(func(d *fakeDirectory) { d.groups[1].Members = []string{"anna", "cia"} })
	e.sync()
	if c := cia.channel(kindGroup, "finance"); c == nil || c.Unread != 0 {
		t.Errorf("the new member: %+v", c)
	}
	bo.want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", finance.ID), nil, nil)

	// The channel of a group that is gone can be read but not written in.
	e.dir.change(func(d *fakeDirectory) { d.groups = d.groups[:1] })
	e.sync()
	if c := anna.channel(kindGroup, "finance"); c == nil || !c.Archived || c.CanWrite {
		t.Errorf("after the group was deleted: %+v", c)
	}
	anna.want(403, "POST", fmt.Sprintf("/api/channels/%d/messages", finance.ID), obj{"text": "x"}, nil)
	if got := cia.texts(finance.ID); !slices.Equal(got, []string{"anna: the budget"}) {
		t.Errorf("%q", got)
	}
	e.dir.change(func(d *fakeDirectory) { d.groups = append(d.groups, Group{Name: "finance", Members: []string{"bo"}}) })
	e.sync()
	// A new group with the same name does not see what the earlier one wrote.
	if c := bo.channel(kindGroup, "finance"); c == nil || c.Archived || c.ID == finance.ID || c.LastMessage != 0 {
		t.Errorf("a new group with the same name: %+v", c)
	}
	bo.want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", finance.ID), nil, nil)
	if got := cia.texts(finance.ID); len(got) != 1 {
		t.Errorf("the earlier members can no longer read: %q", got)
	}
}

func TestAnnouncements(t *testing.T) {
	e := newEnv(t)
	id := e.user("anna").channel(kindInfo, "Announcements").ID
	e.user("anna").want(403, "POST", fmt.Sprintf("/api/channels/%d/messages", id), obj{"text": "x"}, nil)
	m := e.user("admin").post(id, "The office is closed")
	e.user("anna").want(403, "PUT", fmt.Sprintf("/api/messages/%d", m.ID), obj{"text": "open"}, nil)
	// Someone who comes later has the announcements unread.
	e.dir.change(func(d *fakeDirectory) {
		d.people = append(d.people, Person{UID: "dan", Name: "Dan", Active: true, Number: 5})
	})
	if c := e.user("dan").channel(kindInfo, "Announcements"); c == nil || c.Unread != 1 {
		t.Errorf("%+v", c)
	}
}

func TestPrivateAndOpenChannels(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia, admin := e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")
	var secret Channel
	anna.want(201, "POST", "/api/channels", obj{"kind": "private", "name": " The  merger\n", "members": []string{"bo", "bo"}}, &secret)
	if secret.Name != "The merger" || !secret.CanManage || !slices.Equal(secret.Members, []string{"anna", "bo"}) {
		t.Fatalf("%+v", secret)
	}
	msgs, mem := fmt.Sprintf("/api/channels/%d/messages", secret.ID), fmt.Sprintf("/api/channels/%d/members", secret.ID)
	m := anna.post(secret.ID, "sign on Friday")
	for _, u := range []user{cia, admin} {
		if u.channel(kindPrivate, "The merger") != nil {
			t.Error("someone outside sees the private channel")
		}
		u.want(404, "GET", msgs, nil, nil)
		u.want(404, "POST", mem, obj{"members": []string{"cia"}}, nil)
		u.want(404, "DELETE", mem+"/bo", nil, nil)
		u.want(404, "PUT", fmt.Sprintf("/api/channels/%d", secret.ID), obj{"name": "x"}, nil)
		u.want(404, "DELETE", fmt.Sprintf("/api/messages/%d", m.ID), nil, nil)
		u.want(404, "POST", fmt.Sprintf("/api/channels/%d/read", secret.ID), obj{"message": m.ID}, nil)
		// The answer does not reveal that the name is taken.
		u.want(201, "POST", "/api/channels", obj{"kind": "private", "name": "The merger"}, nil)
	}
	// Answering a message from elsewhere would show its text.
	all := cia.channel(kindAll, "Everyone").ID
	cia.want(400, "POST", fmt.Sprintf("/api/channels/%d/messages", all), obj{"text": "x", "replyTo": m.ID}, nil)
	anna.want(400, "POST", fmt.Sprintf("/api/channels/%d/messages", all), obj{"text": "x", "replyTo": m.ID}, nil)
	bo.want(403, "PUT", fmt.Sprintf("/api/channels/%d", secret.ID), obj{"name": "x"}, nil)
	bo.want(403, "DELETE", mem+"/anna", nil, nil)
	anna.want(204, "DELETE", mem+"/bo", nil, nil)
	bo.want(404, "GET", msgs, nil, nil)
	bo.want(404, "PUT", fmt.Sprintf("/api/messages/%d", m.ID), obj{"text": "x"}, nil)

	var open Channel
	anna.want(201, "POST", "/api/channels", obj{"kind": "open", "name": "Lunch", "topic": "Where today?"}, &open)
	bo.want(400, "POST", "/api/channels", obj{"kind": "open", "name": "lunch"}, nil)
	bo.want(400, "POST", "/api/channels", obj{"kind": "open", "name": "everyone"}, nil)
	bo.want(400, "POST", "/api/channels", obj{"kind": "all", "name": "x"}, nil)
	bo.want(400, "POST", "/api/channels", obj{"kind": "open", "name": " \u200b "}, nil)
	bo.want(400, "POST", "/api/channels", obj{"kind": "open", "name": "x", "members": []string{"nobody"}}, nil)
	msgs, mem = fmt.Sprintf("/api/channels/%d/messages", open.ID), fmt.Sprintf("/api/channels/%d/members", open.ID)
	anna.post(open.ID, "pizza?")
	if c := bo.channel(kindOpen, "Lunch"); c == nil || c.Member || c.CanWrite || c.Unread != 0 {
		t.Errorf("before joining: %+v", c)
	}
	bo.want(200, "GET", msgs, nil, nil)
	bo.want(403, "POST", msgs, obj{"text": "x"}, nil)
	bo.want(403, "POST", mem, obj{"members": []string{"cia"}}, nil)
	bo.want(200, "POST", mem, obj{"members": []string{"bo"}}, nil)
	bo.post(open.ID, "yes")
	bo.want(204, "DELETE", mem+"/bo", nil, nil)
	bo.want(403, "POST", msgs, obj{"text": "x"}, nil)
	// An administrator manages open channels.
	admin.want(200, "PUT", fmt.Sprintf("/api/channels/%d", open.ID), obj{"archived": true}, &open)
	if open.Name != "Lunch" || !open.Archived {
		t.Errorf("%+v", open)
	}
	anna.want(403, "POST", msgs, obj{"text": "x"}, nil)
	if bo.channel(kindOpen, "Lunch") != nil {
		t.Error("an archived channel is shown to those outside it")
	}
}

func TestDirectMessages(t *testing.T) {
	e := newEnv(t)
	anna, bo, admin := e.user("anna"), e.user("bo"), e.user("admin")
	var c, again Channel
	anna.want(200, "POST", "/api/direct", obj{"members": []string{"bo"}}, &c)
	if bo.channel(kindDirect, "") != nil {
		t.Error("an empty conversation is shown to the other")
	}
	m := anna.post(c.ID, "psst")
	bo.want(200, "POST", "/api/direct", obj{"members": []string{"anna"}}, &again)
	if again.ID != c.ID || again.Unread != 1 {
		t.Errorf("the other way round: %+v", again)
	}
	for _, bad := range [][]string{{}, {"anna"}, {"nobody"}, {"admin", "bo", "cia", "a", "b", "c", "d", "e", "f"}} {
		anna.want(400, "POST", "/api/direct", obj{"members": bad}, nil)
	}
	admin.want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", c.ID), nil, nil)
	admin.want(404, "DELETE", fmt.Sprintf("/api/messages/%d", m.ID), nil, nil)
	// An administrator in the conversation cannot delete the other's either.
	anna.want(200, "POST", "/api/direct", obj{"members": []string{"admin"}}, &c)
	m = anna.post(c.ID, "you said so")
	admin.want(403, "DELETE", fmt.Sprintf("/api/messages/%d", m.ID), nil, nil)
}

func TestMessages(t *testing.T) {
	e := newEnv(t)
	anna, bo, admin := e.user("anna"), e.user("bo"), e.user("admin")
	id := anna.channel(kindAll, "Everyone").ID
	path := fmt.Sprintf("/api/channels/%d/messages", id)
	for _, bad := range []string{"", " \n ", strings.Repeat("å", maxText+1)} {
		anna.want(400, "POST", path, obj{"text": bad}, nil)
	}
	anna.post(id, strings.Repeat("😀", maxText))

	// The same message sent again is not doubled.
	var a, b Message
	anna.want(200, "POST", path, obj{"text": "Hello", "nonce": "n1"}, &a)
	anna.want(200, "POST", path, obj{"text": "Hello", "nonce": "n1"}, &b)
	bo.want(200, "POST", path, obj{"text": "Hi", "nonce": "n1", "replyTo": a.ID}, &b)
	if got := anna.texts(id); len(got) != 3 || b.Author != "bo" || b.ReplyTo == nil || b.ReplyTo.Text != "Hello" {
		t.Fatalf("%d messages, %+v", len(got), b)
	}
	if c := anna.channel(kindAll, "Everyone"); c.Unread != 1 {
		t.Errorf("unread: %+v", c)
	}
	anna.want(204, "POST", fmt.Sprintf("/api/channels/%d/read", id), obj{"message": int64(1) << 60}, nil)
	if c := anna.channel(kindAll, "Everyone"); c.Unread != 0 || c.LastRead != b.ID {
		t.Errorf("after reading: %+v", c)
	}

	one := fmt.Sprintf("/api/messages/%d", a.ID)
	bo.want(403, "PUT", one, obj{"text": "Bye"}, nil)
	bo.want(403, "DELETE", one, nil, nil)
	admin.want(403, "PUT", one, obj{"text": "Bye"}, nil)
	anna.want(200, "PUT", one, obj{"text": "Hello all"}, &a)
	if a.Text != "Hello all" || a.Edited == 0 {
		t.Errorf("%+v", a)
	}
	admin.want(200, "DELETE", one, nil, &a)
	if a.Text != "" || !a.Deleted {
		t.Errorf("%+v", a)
	}
	anna.want(403, "PUT", one, obj{"text": "back"}, nil)
	var p Page
	bo.want(200, "GET", path, nil, &p)
	if q := p.Messages[2].ReplyTo; q == nil || q.Text != "" || !q.Deleted {
		t.Errorf("the quote still has the text: %+v", q)
	}
}

func TestPaging(t *testing.T) {
	e := newEnv(t)
	// Written over several hours.
	now := time.Now()
	e.s.limit.now = func() time.Time { now = now.Add(time.Minute); return now }
	anna := e.user("anna")
	id := anna.channel(kindAll, "Everyone").ID
	var ids []int64
	for i := range 2*pageSize + 10 {
		ids = append(ids, anna.post(id, fmt.Sprint(i)).ID)
	}
	get := func(q string) ([]int64, bool) {
		var p Page
		anna.want(200, "GET", fmt.Sprintf("/api/channels/%d/messages%s", id, q), nil, &p)
		var out []int64
		for _, m := range p.Messages {
			out = append(out, m.ID)
		}
		return out, p.More
	}
	for _, c := range []struct {
		q    string
		want []int64
		more bool
	}{
		{"", ids[pageSize+10:], true},
		{fmt.Sprintf("?before=%d", ids[pageSize+10]), ids[10 : pageSize+10], true},
		{fmt.Sprintf("?before=%d", ids[10]), ids[:10], false},
		{fmt.Sprintf("?after=%d", ids[0]), ids[1 : pageSize+1], true},
		{fmt.Sprintf("?after=%d", ids[pageSize+9]), ids[pageSize+10:], false},
	} {
		if got, more := get(c.q); !slices.Equal(got, c.want) || more != c.more {
			t.Errorf("%q: %v %v", c.q, got, more)
		}
	}
}

func TestDisabledAccounts(t *testing.T) {
	e := newEnv(t)
	anna, bo := e.user("anna"), e.user("bo")
	var c Channel
	anna.want(200, "POST", "/api/direct", obj{"members": []string{"bo"}}, &c)
	bo.post(c.ID, "from the first Bo")

	e.dir.change(func(d *fakeDirectory) { d.people[2].Active = false })
	e.sync()
	bo.want(401, "GET", "/api/state", nil, nil)
	if e.s.auth.StartSession("bo"); e.user("bo").do("GET", "/api/state", nil, nil) != 401 {
		t.Error("a disabled account could sign in")
	}
	e.dir.change(func(d *fakeDirectory) { d.people[2].Active = true })
	bo = e.user("bo") // read from the directory at sign-in
	if got := bo.texts(c.ID); len(got) != 1 {
		t.Errorf("back again: %q", got)
	}

	// The directory failing signs nobody out.
	e.dir.change(func(d *fakeDirectory) { d.err = errors.New("down") })
	if e.s.sync() == nil {
		t.Error("no error")
	}
	bo.want(200, "GET", "/api/state", nil, nil)

	// A new person with the same user name gets nothing of the earlier one's.
	e.dir.change(func(d *fakeDirectory) {
		d.err, d.people[2] = nil, Person{UID: "bo", Name: "Bo Nilsson", Active: true, Number: 9}
	})
	// The chat has not heard of it yet when the new Bo signs in.
	first := bo
	bo = e.user("bo")
	first.want(401, "GET", "/api/state", nil, nil)
	bo.want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", c.ID), nil, nil)
	if got := anna.texts(c.ID); !slices.Equal(got, []string{"bo#0: from the first Bo"}) {
		t.Errorf("%q", got)
	}
	var d Channel
	anna.want(200, "POST", "/api/direct", obj{"members": []string{"bo"}}, &d)
	if d.ID == c.ID {
		t.Error("the new Bo got the old conversation")
	}
	if g := bo.channel(kindGroup, "finance"); g == nil || !slices.Equal(g.Members, []string{"anna", "bo"}) {
		t.Errorf("%+v", g)
	}

	// Deleted and created again.
	e.dir.change(func(d *fakeDirectory) { d.people = d.people[:2] })
	e.sync()
	e.dir.change(func(d *fakeDirectory) {
		d.people = append(d.people, Person{UID: "bo", Name: "Bo Tre", Active: true, Number: 9})
	})
	e.user("bo").want(404, "GET", fmt.Sprintf("/api/channels/%d/messages", d.ID), nil, nil)
}

func TestRestart(t *testing.T) {
	e := newEnv(t)
	anna := e.user("anna")
	id := anna.channel(kindAll, "Everyone").ID
	anna.post(id, "still here")
	_ = e.s.st.Close()
	e.start()
	anna.e = e
	if got := anna.texts(id); !slices.Equal(got, []string{"anna: still here"}) {
		t.Errorf("after a restart: %q", got)
	}
	// The cookie is not in the database.
	var n int
	if err := e.s.st.db.QueryRow("SELECT count(*) FROM sessions WHERE id = ?", anna.cookie).Scan(&n); err != nil || n != 0 {
		t.Error("the database has the cookie", err)
	}
	e.s.st.now = func() time.Time { return time.Now().Add(sessionTTL + time.Hour) }
	anna.want(401, "GET", "/api/state", nil, nil)
}

// stream opens the events of a page and gives them one at a time.
func (u user) stream(srv *httptest.Server) func() string {
	u.e.t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+"/api/events", nil)
	req.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: u.cookie})
	resp, err := srv.Client().Do(req)
	if err != nil {
		u.e.t.Fatal(err)
	}
	u.e.t.Cleanup(func() { _ = resp.Body.Close() })
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				lines <- d
			}
		}
	}()
	return func() string {
		select {
		case l, ok := <-lines:
			if !ok {
				return "closed"
			}
			return l
		case <-time.After(5 * time.Second):
			return "nothing"
		}
	}
}

func TestEvents(t *testing.T) {
	e := newEnv(t)
	e.s.heartbeat = 50 * time.Millisecond
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	defer e.s.hub.close()
	anna, bo, cia := e.user("anna"), e.user("bo"), e.user("cia")
	next := map[string]func() string{"anna": anna.stream(srv), "bo": bo.stream(srv), "cia": cia.stream(srv)}
	for who, n := range next {
		if got := n(); got != "{}" {
			t.Fatalf("%s: %s", who, got)
		}
	}
	finance, all := anna.channel(kindGroup, "finance").ID, anna.channel(kindAll, "Everyone").ID
	m := anna.post(finance, "for finance")
	anna.want(200, "PUT", fmt.Sprintf("/api/messages/%d", m.ID), obj{"text": "changed"}, nil)
	bo.want(204, "POST", fmt.Sprintf("/api/channels/%d/read", finance), obj{"message": m.ID}, nil)
	anna.post(all, "for all")
	want := func(who, text string) {
		t.Helper()
		if got := next[who](); !strings.Contains(got, text) {
			t.Fatalf("%s got %s, want %s", who, got, text)
		}
	}
	want("bo", "for finance")
	want("bo", "changed")
	want("bo", `"type":"read"`)
	want("bo", "for all")
	want("cia", "for all") // and nothing about finance before it

	// A conversation appears with its first message.
	var c Channel
	anna.want(200, "POST", "/api/direct", obj{"members": []string{"cia"}}, &c)
	anna.post(c.ID, "hello Cia")
	want("cia", `"type":"state"`)
	want("cia", "hello Cia")

	// Signing out ends the stream, and so does a disabled account.
	bo.want(204, "POST", "/logout", obj{}, nil)
	want("bo", "closed")
	e.dir.change(func(d *fakeDirectory) { d.people[3].Active = false })
	e.sync()
	want("cia", "closed")
}

// A page that does not read its events does not hold up the others.
func TestSlowPage(t *testing.T) {
	h := newHub()
	slow, ok := h.subscribe("anna"), h.subscribe("bo")
	for range queue + 1 {
		h.send(event{Type: "state"}, "anna", "bo")
		<-ok.ch
	}
	n := 0
	for range slow.ch {
		n++
	}
	if n != queue {
		t.Errorf("%d events before it was closed", n)
	}
	h.unsubscribe(slow)
	h.close()
	if _, open := <-h.subscribe("anna").ch; open {
		t.Error("a closed hub took a new page")
	}
}

func TestManyAtOnce(t *testing.T) {
	e := newEnv(t)
	users := []user{e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")}
	id := users[0].channel(kindAll, "Everyone").ID
	var wg sync.WaitGroup
	for i, u := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				var m Message
				if code := u.do("POST", fmt.Sprintf("/api/channels/%d/messages", id), obj{"text": fmt.Sprint(i, j)}, &m); code != 200 {
					t.Errorf("%d", code)
				}
				_ = u.do("GET", "/api/state", nil, nil)
			}
		}()
	}
	wg.Wait()
	var n int
	if err := e.s.st.db.QueryRow("SELECT count(*) FROM messages").Scan(&n); err != nil || n != 80 {
		t.Errorf("%d messages, %v", n, err)
	}
}

func TestNewerDatabase(t *testing.T) {
	e := newEnv(t)
	if _, err := e.s.st.db.Exec("PRAGMA user_version = 1000"); err != nil {
		t.Fatal(err)
	}
	_ = e.s.st.Close()
	if _, err := openStore(e.path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("%v", err)
	}
}

func TestSignInWithoutDirectory(t *testing.T) {
	e := newEnv(t)
	e.dir.change(func(d *fakeDirectory) { d.err = errors.New("down") })
	e.user("anna").want(200, "GET", "/api/state", nil, nil)
	e.user("dan").want(401, "GET", "/api/state", nil, nil)
}

func TestSignOutEverywhere(t *testing.T) {
	e := newEnv(t)
	computer, phone, bo := e.user("anna"), e.user("anna"), e.user("bo")
	page := e.s.hub.subscribe("anna")
	computer.want(204, "DELETE", "/api/sessions", nil, nil)
	computer.want(401, "GET", "/api/state", nil, nil)
	phone.want(401, "GET", "/api/state", nil, nil)
	bo.want(200, "GET", "/api/state", nil, nil)
	if _, open := <-page.ch; open {
		t.Error("an open page is still connected")
	}
}

func TestLimits(t *testing.T) {
	e := newEnv(t)
	now := time.Now()
	e.s.limit.now = func() time.Time { return now }
	anna, bo := e.user("anna"), e.user("bo")
	id := anna.channel(kindAll, "Everyone").ID
	at := fmt.Sprintf("/api/channels/%d/messages", id)
	for range burst {
		anna.post(id, "x")
	}
	anna.want(429, "POST", at, obj{"text": "x"}, nil)
	anna.want(200, "GET", at, nil, nil)
	bo.post(id, "someone else")
	now = now.Add(time.Second)
	for range perSecond {
		anna.post(id, "x")
	}
	anna.want(429, "POST", at, obj{"text": "x"}, nil)

	for range maxPages {
		e.s.hub.subscribe("anna")
	}
	if _, open := <-e.s.hub.subscribe("anna").ch; open {
		t.Error("too many pages")
	}
	select {
	case <-e.s.hub.subscribe("bo").ch:
		t.Error("someone else's page was refused")
	default:
	}
}
