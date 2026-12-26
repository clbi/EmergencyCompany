package chat

import (
	"context"
	"encoding/base64"
	"encoding/hex"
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

	"github.com/clbi/emergencycompany/internal/webpush"
)

func TestMentioned(t *testing.T) {
	uids := []string{"anna", "bo", "bo.ek", "cia-d"}
	for text, want := range map[string][]string{
		"hi @anna":                       {"anna"},
		"@Anna, @bo.ek. @anna":           {"anna", "bo.ek"},
		"(@bo) and **@cia-d**":           {"bo", "cia-d"},
		"ask @bo.":                       {"bo"},
		"@annabel @nobody @ @@anna":      {},
		"mail x@anna or å@bo":            {},
		"https://example.com/@anna":      {},
		"`@anna` and ```\n@bo\n``` @bo_": {"bo"},
		"@all look":                      uids,
	} {
		if got := mentioned(text, uids); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	if got := mentioned("@all", []string{"all", "bo"}); !slices.Equal(got, []string{"all"}) {
		t.Errorf("a person called all: %q", got)
	}
}

func TestMentions(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia := e.user("anna"), e.user("bo"), e.user("cia")
	finance := anna.channel(kindGroup, "finance").ID
	m := anna.post(finance, "@bo and @cia and @anna, see this")
	// Someone outside the channel is not mentioned, and nobody mentions themselves.
	if !slices.Equal(m.Mentions, []string{"bo"}) {
		t.Fatalf("%q", m.Mentions)
	}
	anna.post(finance, "nothing")
	if c := bo.channel(kindGroup, "finance"); c.Unread != 2 || c.Mentions != 1 {
		t.Errorf("%+v", c)
	}
	one := fmt.Sprintf("/api/messages/%d", m.ID)
	var changed Message
	anna.want(200, "PUT", one, obj{"text": "never mind"}, &changed)
	if c := bo.channel(kindGroup, "finance"); len(changed.Mentions) != 0 || c.Mentions != 0 {
		t.Errorf("after the change: %q %+v", changed.Mentions, c)
	}
	m = anna.post(finance, "@all")
	if c := bo.channel(kindGroup, "finance"); c.Mentions != 1 {
		t.Errorf("%+v", c)
	}
	bo.want(204, "POST", fmt.Sprintf("/api/channels/%d/read", finance), obj{"message": m.ID}, nil)
	if c := bo.channel(kindGroup, "finance"); c.Mentions != 0 {
		t.Errorf("after reading: %+v", c)
	}

	// A mention stays with the person when someone else gets the user name.
	all := cia.channel(kindAll, "Everyone").ID
	cia.post(all, "hello @bo")
	e.dir.change(func(d *fakeDirectory) { d.people[2] = Person{UID: "bo", Name: "Bo Nilsson", Active: true, Number: 9} })
	e.sync()
	var p Page
	cia.want(200, "GET", fmt.Sprintf("/api/channels/%d/messages", all), nil, &p)
	if got := p.Messages[0].Mentions; !slices.Equal(got, []string{"bo#0"}) {
		t.Errorf("%q", got)
	}
	if c := e.user("bo").channel(kindAll, "Everyone"); c.Mentions != 0 {
		t.Errorf("the new Bo: %+v", c)
	}
}

func TestReactions(t *testing.T) {
	e := newEnv(t)
	anna, bo, cia, admin := e.user("anna"), e.user("bo"), e.user("cia"), e.user("admin")
	m := admin.post(anna.channel(kindInfo, "Announcements").ID, "Closed today")
	path := fmt.Sprintf("/api/messages/%d/reactions", m.ID)
	bo.want(200, "PUT", path, obj{"emoji": "👀", "on": true}, nil)
	bo.want(200, "PUT", path, obj{"emoji": "👍", "on": true}, nil)
	bo.want(200, "PUT", path, obj{"emoji": "👍", "on": true}, nil)
	anna.want(200, "PUT", path, obj{"emoji": "👍", "on": true}, nil)
	bo.want(200, "PUT", path, obj{"emoji": "👀", "on": false}, &m)
	if len(m.Reactions) != 1 || m.Reactions[0].Emoji != "👍" || !slices.Equal(m.Reactions[0].People, []string{"bo", "anna"}) {
		t.Fatalf("%+v", m.Reactions)
	}
	bo.want(400, "PUT", path, obj{"emoji": "<b>", "on": true}, nil)

	finance := anna.post(anna.channel(kindGroup, "finance").ID, "x")
	for _, u := range []user{cia, admin} {
		u.want(404, "PUT", fmt.Sprintf("/api/messages/%d/reactions", finance.ID), obj{"emoji": "👍", "on": true}, nil)
	}
	var open Channel
	anna.want(201, "POST", "/api/channels", obj{"kind": "open", "name": "Lunch"}, &open)
	lunch := anna.post(open.ID, "@anna pizza")
	cia.want(403, "PUT", fmt.Sprintf("/api/messages/%d/reactions", lunch.ID), obj{"emoji": "👍", "on": true}, nil)

	// Nothing is left of a deleted message.
	var deleted Message
	admin.want(200, "DELETE", fmt.Sprintf("/api/messages/%d", m.ID), nil, &deleted)
	if len(deleted.Reactions) != 0 {
		t.Errorf("%+v", deleted.Reactions)
	}
	bo.want(403, "PUT", path, obj{"emoji": "👍", "on": true}, nil)
}

// fakeSender is the push services. fail gives the answer to a message.
type fakeSender struct {
	sent chan string // the browser and the notice
	mu   sync.Mutex
	fail func(endpoint string) error
}

func (f *fakeSender) Send(_ context.Context, sub webpush.Subscription, m webpush.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n notice
	if err := json.Unmarshal(m.Payload, &n); err != nil {
		return err
	}
	f.sent <- fmt.Sprintf("%s: %s: %s", strings.TrimPrefix(sub.Endpoint, "https://fcm.googleapis.com/"), n.Title, n.Body)
	if f.fail != nil {
		return f.fail(sub.Endpoint)
	}
	return nil
}

func (f *fakeSender) want(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for range want {
		select {
		case s := <-f.sent:
			got = append(got, s)
		case <-time.After(5 * time.Second):
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func withPush(t *testing.T, e *env) *fakeSender {
	t.Helper()
	f := &fakeSender{sent: make(chan string, 100)}
	e.s.push = newPusher(e.s.st, f, "the key", nil)
	e.s.push.delay, e.s.push.retry = 0, time.Millisecond
	t.Cleanup(e.s.push.close)
	return f
}

func browser(name string) obj {
	// The P-256 base point is a valid public key.
	g, _ := hex.DecodeString("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
	enc := base64.RawURLEncoding.EncodeToString
	return obj{"endpoint": "https://fcm.googleapis.com/" + name, "expirationTime": nil, "keys": obj{"p256dh": enc(g), "auth": enc(make([]byte, 16))}}
}

func TestPush(t *testing.T) {
	e := newEnv(t)
	f := withPush(t, e)
	anna, bo, phone, cia := e.user("anna"), e.user("bo"), e.user("bo"), e.user("cia")
	var key struct{ Key string }
	bo.want(200, "GET", "/api/push", nil, &key)
	if key.Key != "the key" {
		t.Errorf("%q", key.Key)
	}
	bo.want(400, "POST", "/api/push/test", obj{}, nil)
	bad := browser("x")
	bad["endpoint"] = "https://10.20.0.10/"
	bo.want(400, "PUT", "/api/push", bad, nil)
	anna.want(204, "PUT", "/api/push", browser("anna"), nil)
	bo.want(204, "PUT", "/api/push", browser("old"), nil)
	bo.want(204, "PUT", "/api/push", browser("bo"), nil) // instead of the old one
	phone.want(204, "PUT", "/api/push", browser("phone"), nil)
	cia.want(204, "PUT", "/api/push", browser("cia"), nil)
	bo.want(204, "POST", "/api/push/test", obj{}, nil)
	f.want(t, "bo: The chat: Notifications work")

	all, finance := anna.channel(kindAll, "Everyone").ID, anna.channel(kindGroup, "finance").ID
	anna.post(all, "nobody is told about this")
	m := anna.post(finance, "the secret @bo @cia") // Cia is not in the channel
	f.want(t, "bo: Anna Berg: Mentioned you", "phone: Anna Berg: Mentioned you")
	bo.want(200, "POST", fmt.Sprintf("/api/channels/%d/messages", finance), obj{"text": "ok", "replyTo": m.ID}, nil)
	f.want(t, "anna: Bo Ek: Answered you")
	e.user("admin").post(anna.channel(kindInfo, "Announcements").ID, "Closed")
	f.want(t, "anna: Ada Min: New announcement", "bo: Ada Min: New announcement", "phone: Ada Min: New announcement", "cia: Ada Min: New announcement")
	var c Channel
	cia.want(200, "POST", "/api/direct", obj{"members": []string{"anna"}}, &c)
	cia.post(c.ID, "psst")
	f.want(t, "anna: Cia Dahl: Wrote to you")

	// Signing out, and an account that is disabled, end the notifications.
	phone.want(204, "POST", "/logout", obj{}, nil)
	e.dir.change(func(d *fakeDirectory) { d.people[3].Active = false })
	e.sync()
	anna.post(all, "@all")
	f.want(t, "bo: Anna Berg: Mentioned you")

	// The same browser with someone else signed in.
	anna.want(204, "PUT", "/api/push", browser("bo"), nil)
	anna.post(all, "@bo")
	bo.post(all, "@anna")
	f.want(t, "bo: Bo Ek: Mentioned you")
	anna.want(204, "DELETE", "/api/push", nil, nil)
	bo.post(all, "@anna again")
	e.s.push.wg.Wait()
	if len(f.sent) != 0 {
		t.Errorf("one too many: %s", <-f.sent)
	}
}

func TestPushFailures(t *testing.T) {
	e := newEnv(t)
	f := withPush(t, e)
	anna, bo := e.user("anna"), e.user("bo")
	all := anna.channel(kindAll, "Everyone").ID
	bo.want(204, "PUT", "/api/push", browser("bo"), nil)
	const told = "bo: Anna Berg: Mentioned you"

	// It is sent again when the push service is busy, but not for ever.
	f.fail = func(string) error { return &webpush.StatusError{Status: 503} }
	anna.post(all, "@bo")
	f.want(t, told, told, told, told)
	e.s.push.wg.Wait()
	f.fail = func(string) error { return &webpush.StatusError{Status: 400} }
	anna.post(all, "@bo")
	f.want(t, told)
	bo.want(400, "POST", "/api/push/test", obj{}, nil)
	f.want(t, "bo: The chat: Notifications work")
	e.s.push.wg.Wait()

	// What has been read, on any device, or deleted in the meantime is not sent.
	f.fail = nil
	e.s.push.delay = 300 * time.Millisecond
	m := anna.post(all, "@bo")
	bo.want(204, "POST", fmt.Sprintf("/api/channels/%d/read", all), obj{"message": m.ID}, nil)
	m = anna.post(all, "@bo")
	anna.want(200, "DELETE", fmt.Sprintf("/api/messages/%d", m.ID), nil, nil)
	e.s.push.wg.Wait()
	if len(f.sent) != 0 {
		t.Errorf("sent anyway: %s", <-f.sent)
	}
	e.s.push.delay = 0
	f.fail = func(string) error { return webpush.ErrGone }
	anna.post(all, "@bo")
	f.want(t, told)
	e.s.push.wg.Wait()
	anna.post(all, "@bo")
	e.s.push.wg.Wait()
	if len(f.sent) != 0 {
		t.Error("the browser that is gone was not removed")
	}

	// Closing does not wait for the messages that have not been sent.
	e.s.push.delay = time.Hour
	anna.post(all, "@bo")
	e.s.push.close()
}

func TestOpenPusher(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(filepath.Join(dir, "chat.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	a, err := openPusher(st, dir, "https://chatt.contoso.se/oidc/callback", nil)
	b, err2 := openPusher(st, dir, "https://chatt.contoso.se/oidc/callback", nil)
	if errors.Join(err, err2) != nil || a.key == "" || a.key != b.key {
		t.Errorf("the key was not kept: %v %v", err, err2)
	}
}

func TestInstallable(t *testing.T) {
	e := newEnv(t)
	for path, want := range map[string]string{"/manifest.webmanifest": "application/manifest+json", "/sw.js": "javascript", "/static/icon-192.png": "image/png", "/static/icon-512.png": "image/png", "/static/badge.png": "image/png"} {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), want) {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		if strings.HasPrefix(path, "/manifest") && !strings.Contains(w.Body.String(), "Contoso") {
			t.Errorf("%s", w.Body)
		}
	}
}
