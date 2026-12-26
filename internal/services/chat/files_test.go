package chat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

var png = []byte("\x89PNG\r\n\x1a\nnot much of a picture")

// upload sends a file and returns the answer's code.
func (u user) upload(channel int64, name string, body []byte, more string) (File, int) {
	u.e.t.Helper()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/files?channel=%d&name=%s%s", channel, url.QueryEscape(name), more), bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Requested-With", "chat")
	r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: u.cookie})
	w := httptest.NewRecorder()
	u.e.h.ServeHTTP(w, r)
	var f File
	if w.Code == http.StatusCreated {
		if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
			u.e.t.Fatal(err)
		}
	}
	return f, w.Code
}

func (u user) mustUpload(channel int64, name string, body []byte) File {
	u.e.t.Helper()
	f, code := u.upload(channel, name, body, "")
	if code != http.StatusCreated {
		u.e.t.Fatalf("uploading %s: %d", name, code)
	}
	return f
}

func (u user) get(path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	r.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: u.cookie})
	w := httptest.NewRecorder()
	u.e.h.ServeHTTP(w, r)
	return w
}

func (e *env) onDisk() int {
	e.t.Helper()
	fs, err := os.ReadDir(e.s.st.files)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(fs)
}

func TestFiles(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia, admin := e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")
	finance := anna.channel(kindGroup, "finance").ID
	path := fmt.Sprintf("/api/channels/%d/messages", finance)

	budget := anna.mustUpload(finance, `C:\docs\Årsbudget "2026".html`, []byte("<script>alert(1)</script>"))
	pic, _ := anna.upload(finance, "photo.png", png, "&width=300&height=200")
	if budget.Name != `Årsbudget "2026".html` || budget.Image || !pic.Image || pic.Width != 300 || pic.Height != 200 {
		t.Fatalf("%+v %+v", budget, pic)
	}
	// Before it is sent only the one who uploaded it has it.
	if anna.get("/files/"+pic.ID).Code != 200 || bo.get("/files/"+pic.ID).Code != 404 {
		t.Error("a file that is not sent")
	}
	bo.want(404, "DELETE", "/api/files/"+pic.ID, obj{}, nil)
	bo.want(400, "POST", path, obj{"files": []string{pic.ID}}, nil)
	all := anna.channel(kindAll, "Everyone").ID
	anna.want(400, "POST", fmt.Sprintf("/api/channels/%d/messages", all), obj{"files": []string{pic.ID}}, nil)

	var m Message
	in := obj{"files": []string{pic.ID, budget.ID}, "nonce": "n"}
	anna.want(200, "POST", path, in, &m)
	if len(m.Files) != 2 || m.Files[0].ID != pic.ID || m.Files[1].ID != budget.ID {
		t.Fatalf("%+v", m)
	}
	var again Message
	anna.want(200, "POST", path, in, &again)
	if again.ID != m.ID {
		t.Error("the message was doubled")
	}
	anna.want(400, "POST", path, obj{"files": []string{pic.ID}}, nil) // it is in the first message
	anna.want(404, "DELETE", "/api/files/"+pic.ID, obj{}, nil)
	var reply Message
	bo.want(200, "POST", path, obj{"text": "Thanks", "replyTo": m.ID}, &reply)
	if reply.ReplyTo.File != "photo.png" {
		t.Errorf("%+v", reply.ReplyTo)
	}

	// Pictures are shown, everything else is downloaded, and nothing can run.
	w := bo.get("/files/" + budget.ID)
	if h := w.Header(); w.Code != 200 || w.Body.String() != "<script>alert(1)</script>" || h.Get("Content-Type") != "application/octet-stream" ||
		!strings.HasPrefix(h.Get("Content-Disposition"), "attachment; filename*=utf-8''%C3%85rsbudget") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%d %v", w.Code, h)
	}
	w = bo.get("/files/" + pic.ID)
	if h := w.Header(); h.Get("Content-Type") != "image/png" || !strings.HasPrefix(h.Get("Content-Disposition"), "inline") || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") ||
		h.Get("Cache-Control") != "private, no-cache" {
		t.Errorf("%v", h)
	}
	if h := bo.get("/files/" + pic.ID + "?download").Header(); !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") {
		t.Errorf("%v", h)
	}
	if code := bo.get("/files/"+pic.ID, "If-None-Match", w.Header().Get("ETag")).Code; code != http.StatusNotModified {
		t.Errorf("the same picture again: %d", code)
	}
	// Neither others nor administrators get files from a channel they are not in.
	for _, u := range []user{cia, admin} {
		if code := u.get("/files/"+pic.ID, "If-None-Match", w.Header().Get("ETag")).Code; code != 404 {
			t.Errorf("outside the group: %d", code)
		}
	}
	if code := (user{e, "invalid"}).get("/files/" + pic.ID).Code; code != http.StatusFound {
		t.Errorf("not signed in: %d", code)
	}

	// The text can be taken away when there are files, and the files go with the message.
	anna.want(200, "PUT", fmt.Sprintf("/api/messages/%d", m.ID), obj{"text": ""}, &m)
	bo.want(400, "PUT", fmt.Sprintf("/api/messages/%d", reply.ID), obj{"text": ""}, nil)
	id := m.ID
	m = Message{}
	anna.want(200, "DELETE", fmt.Sprintf("/api/messages/%d", id), obj{}, &m)
	if len(m.Files) != 0 || e.onDisk() != 0 || anna.get("/files/"+pic.ID).Code != 404 {
		t.Errorf("after deleting: %+v, %d on the disk", m, e.onDisk())
	}
	var p Page
	bo.want(200, "GET", path, nil, &p)
	if q := p.Messages[1].ReplyTo; q.File != "" || !q.Deleted {
		t.Errorf("%+v", q)
	}
}

func TestUploadRefused(t *testing.T) {
	e := newEnv(t)
	anna, cia := e.user("anna"), e.user("cia")
	finance, info := anna.channel(kindGroup, "finance").ID, anna.channel(kindInfo, "Announcements").ID
	if _, code := cia.upload(finance, "a", png, ""); code != 404 {
		t.Errorf("a channel one is not in: %d", code)
	}
	if _, code := anna.upload(info, "a", png, ""); code != 403 {
		t.Errorf("a channel one may not write in: %d", code)
	}
	st := e.s.st
	if _, err := st.SaveFile("anna", finance, "a", maxFile+1, 0, 0, strings.NewReader("")); err == nil {
		t.Error("too large a file")
	}
	for _, body := range []string{"short", "longer than it said"} {
		if _, err := st.SaveFile("anna", finance, "a", 10, 0, 0, strings.NewReader(body)); err == nil {
			t.Errorf("wrong size: %s", body)
		}
	}
	st.minFree = 1 << 62
	if _, err := st.SaveFile("anna", finance, "a", 1, 0, 0, strings.NewReader("a")); err != errFull {
		t.Errorf("a full disk: %v", err)
	}
	// Uploads that have begun count too, both their number and their room.
	var fs syscall.Statfs_t
	if err := syscall.Statfs(st.files, &fs); err != nil {
		t.Fatal(err)
	}
	room := fs.Bavail * uint64(fs.Bsize) / 2
	st.minFree = room
	release, err := st.claim("bo", int64(room/2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.claim("anna", int64(room*3/4)); err != errFull {
		t.Errorf("two uploads that do not fit together: %v", err)
	}
	release()
	if release, err = st.claim("anna", int64(room*3/4)); err != nil {
		t.Errorf("after the first was done: %v", err)
	} else {
		release()
	}
	st.minFree = 0
	var done []func()
	for range maxUnsent {
		release, err := st.claim("anna", 0)
		if err != nil {
			t.Fatal(err)
		}
		done = append(done, release)
	}
	if _, err := st.claim("anna", 0); err != errManyFiles {
		t.Errorf("too many uploads at the same time: %v", err)
	}
	for _, release := range done {
		release()
	}
	if e.onDisk() != 0 {
		t.Error("refused files are left on the disk")
	}
	var ids []string
	for range maxUnsent {
		ids = append(ids, anna.mustUpload(finance, "a", nil).ID)
	}
	if _, code := anna.upload(finance, "a", png, ""); code != 400 {
		t.Errorf("more than one may have: %d", code)
	}
	anna.want(400, "POST", fmt.Sprintf("/api/channels/%d/messages", finance), obj{"files": ids[:maxFiles+1]}, nil)
	anna.want(204, "DELETE", "/api/files/"+ids[0], obj{}, nil)
	if e.onDisk() != maxUnsent-1 {
		t.Error("the removed file is left")
	}
}

func TestSweep(t *testing.T) {
	e := newEnv(t)
	anna := e.user("anna")
	id := anna.channel(kindAll, "Everyone").ID
	sent := anna.mustUpload(id, "sent", png)
	anna.want(200, "POST", fmt.Sprintf("/api/channels/%d/messages", id), obj{"files": []string{sent.ID}}, nil)
	anna.mustUpload(id, "never sent", png)
	if err := os.WriteFile(e.s.st.path("LEFTOVER"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{0, 3}, {2 * time.Hour, 2}, {unsentFor + time.Hour, 1}} {
		e.s.st.now = func() time.Time { return time.Now().Add(c.after) }
		if err := e.s.st.Sweep(); err != nil {
			t.Fatal(err)
		}
		if n := e.onDisk(); n != c.want {
			t.Errorf("after %v: %d files, want %d", c.after, n, c.want)
		}
	}
	if w := anna.get("/files/" + sent.ID); w.Code != 200 {
		t.Errorf("the sent file: %d", w.Code)
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"": "file", "..": "file", "a/b\\c.txt": "c.txt", "A\u030Arsbudget.pdf": "Årsbudget.pdf",
		"evil\u202Efdp.exe": "evil fdp.exe", "a\r\nb": "a b", "\xff.txt": "\uFFFD.txt",
	} {
		if got := fileName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := fileName(strings.Repeat("å", 300) + ".pdf"); len([]rune(got)) != maxFileName || !strings.HasSuffix(got, ".pdf") {
		t.Errorf("%q", got)
	}
}

func (u user) find(text string, channel int64) []string {
	u.e.t.Helper()
	var p Page
	u.want(200, "POST", "/api/search", obj{"text": text, "channel": channel}, &p)
	out := []string{}
	for _, m := range p.Messages {
		out = append(out, m.Text)
	}
	return out
}

func TestSearch(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia, admin := e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")
	finance, all := anna.channel(kindGroup, "finance").ID, anna.channel(kindAll, "Everyone").ID
	anna.post(finance, "The Budget for ÅRET is secret")
	post := anna.post(all, "budgeten är klar")
	anna.post(all, `say "NOT" me OR you`)
	f := anna.mustUpload(all, "styrelse_protokoll-2026.pdf", png)
	anna.want(200, "POST", fmt.Sprintf("/api/channels/%d/messages", all), obj{"text": "see this", "files": []string{f.ID}}, nil)

	check := func(u user, text string, in int64, want ...string) {
		t.Helper()
		if got := u.find(text, in); !slices.Equal(got, append([]string{}, want...)) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	check(bo, "budget", 0, "budgeten är klar", "The Budget for ÅRET is secret")
	check(bo, "budget", finance, "The Budget for ÅRET is secret")
	check(bo, "secret budget", 0, "The Budget for ÅRET is secret")
	check(bo, "året", 0, "The Budget for ÅRET is secret")
	check(bo, "a\u030Aret", 0, "The Budget for ÅRET is secret") // å as two characters
	check(bo, "aret", 0)
	check(bo, "protokoll", 0, "see this")
	check(bo, `"not`, 0, `say "NOT" me OR you`)
	check(bo, `* ( " ' : ^`, 0)
	check(bo, "", 0)
	// Those outside the group do not find what is in it.
	check(cia, "budget", 0, "budgeten är klar")
	check(admin, "secret", 0)
	cia.want(404, "POST", "/api/search", obj{"text": "budget", "channel": finance}, nil)
	(user{e, "invalid"}).want(401, "POST", "/api/search", obj{"text": "budget"}, nil)

	one := fmt.Sprintf("/api/messages/%d", post.ID)
	anna.want(200, "PUT", one, obj{"text": "nu är bokslutet klart"}, nil)
	check(cia, "budget", 0)
	check(cia, "bokslut", 0, "nu är bokslutet klart")
	inIndex := func() (n int) {
		t.Helper()
		if err := e.s.st.db.QueryRow("SELECT count(*) FROM search_data WHERE instr(block, CAST('okslut' AS BLOB))").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := inIndex()
	anna.want(200, "DELETE", one, obj{}, nil)
	check(cia, "bokslut", 0)
	// Nothing is left of it in the index either.
	if after := inIndex(); before == 0 || after != 0 {
		t.Errorf("blocks with the deleted word: %d, then %d", before, after)
	}

	// An open channel is found by everyone until it is archived.
	var c Channel
	anna.want(201, "POST", "/api/channels", obj{"kind": "open", "name": "Lunch", "topic": ""}, &c)
	anna.post(c.ID, "pannkakor")
	check(cia, "pannkaka", 0)
	check(cia, "pannkak", 0, "pannkakor")
	anna.want(200, "PUT", fmt.Sprintf("/api/channels/%d", c.ID), obj{"archived": true}, nil)
	check(cia, "pannkak", 0)
	check(anna, "pannkak", 0, "pannkakor")
}

func TestSearchPaging(t *testing.T) {
	e := newEnv(t)
	anna := e.user("anna")
	id := anna.channel(kindAll, "Everyone").ID
	for i := range foundSize + 5 {
		anna.post(id, fmt.Sprintf("number %d", i))
	}
	var a, b Page
	anna.want(200, "POST", "/api/search", obj{"text": "number"}, &a)
	anna.want(200, "POST", "/api/search", obj{"text": "number", "before": a.Messages[foundSize-1].ID}, &b)
	if len(a.Messages) != foundSize || !a.More || len(b.Messages) != 5 || b.More || b.Messages[4].Text != "number 0" {
		t.Errorf("%d %v, %d %v", len(a.Messages), a.More, len(b.Messages), b.More)
	}
}

// An upload that is cut off leaves nothing behind.
func TestInterruptedUpload(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	anna := e.user("anna")
	id := anna.channel(kindAll, "Everyone").ID
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/files?channel=%d&name=a", srv.URL, id), pr)
	req.ContentLength = 1000
	req.Header.Set("X-Requested-With", "chat")
	req.AddCookie(&http.Cookie{Name: weblogin.CookieName(cookie), Value: anna.cookie})
	go func() {
		_, _ = pw.Write(png)
		_ = pw.CloseWithError(io.ErrClosedPipe)
	}()
	if resp, err := srv.Client().Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal(resp.Status)
	}
	for range 100 {
		if e.onDisk() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the part that came is left on the disk")
}
