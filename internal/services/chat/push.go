package chat

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
	"github.com/clbi/emergencycompany/internal/webpush"
)

const (
	// pushDelay is how long a notification waits, so that someone who has the
	// channel in front of them, on any device, is not notified.
	pushDelay = 4 * time.Second
	// pushRetry is the first wait after a push service has asked us to come
	// back later, and pushTries how many times a message is sent.
	pushRetry = 30 * time.Second
	pushTries = 4
	// pushAtOnce is how many notifications are sent at the same time.
	pushAtOnce = 8
)

// sender is a webpush.Sender.
type sender interface {
	Send(ctx context.Context, sub webpush.Subscription, m webpush.Message) error
}

// notice is what the page's service worker is sent. It says who has written
// and not what, since it is shown on a locked phone.
type notice struct {
	Channel int64  `json:"channel"`
	Message int64  `json:"message"`
	Title   string `json:"title"`
	Body    string `json:"body"`
}

// pusher sends notifications to browsers and phones that have asked for them.
type pusher struct {
	st     *store
	sender sender
	key    string // the public key, for the browsers
	log    *slog.Logger
	delay  time.Duration
	retry  time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	slots  chan struct{}

	mu      sync.Mutex
	failing bool
}

func newPusher(st *store, sender sender, key string, log *slog.Logger) *pusher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &pusher{st: st, sender: sender, key: key, log: log, delay: pushDelay, retry: pushRetry, ctx: ctx, cancel: cancel, slots: make(chan struct{}, pushAtOnce)}
}

// openPusher reads the key in the data directory, or creates it the first
// time. The push services are given site's address, to know who is sending.
func openPusher(st *store, dataDir, site string, log *slog.Logger) (*pusher, error) {
	u, err := url.Parse(site)
	if err != nil {
		return nil, err
	}
	key, err := webpush.LoadKey(filepath.Join(dataDir, "vapid.pem"))
	if err != nil {
		return nil, err
	}
	s, err := webpush.NewSender(key, u.Scheme+"://"+u.Host)
	if err != nil {
		return nil, err
	}
	return newPusher(st, s, key.Public(), log), nil
}

// close stops what has not been sent, and waits for it.
func (p *pusher) close() {
	p.cancel()
	p.wg.Wait()
}

func (p *pusher) wait(d time.Duration) bool {
	select {
	case <-p.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// notify tells uids about a new message, in a while.
func (p *pusher) notify(m Message, c Channel, uids []string) {
	if p == nil || len(uids) == 0 {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		if !p.wait(p.delay) {
			return
		}
		author, err := p.st.Person(m.Author)
		if err != nil {
			p.log.Error("a notification could not be made", "error", err)
			return
		}
		to, err := p.st.Subscriptions(m.ID, uids)
		if err != nil {
			p.log.Error("the subscriptions for notifications could not be read", "error", err)
			return
		}
		for _, sub := range to {
			n := notice{Channel: m.Channel, Message: m.ID, Title: author.Name, Body: noticeBody(m, c, sub.uid)}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.deliver(sub, n)
			}()
		}
	}()
}

func noticeBody(m Message, c Channel, uid string) string {
	switch {
	case c.Kind == kindDirect:
		return "Wrote to you"
	case c.Kind == kindInfo:
		return "New announcement"
	case m.ReplyTo != nil && m.ReplyTo.Author == uid:
		return "Answered you"
	}
	return "Mentioned you"
}

func (p *pusher) send(sub subscription, n notice) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
	err = p.sender.Send(p.ctx, sub.Subscription, webpush.Message{Payload: b, Urgency: webpush.High, Topic: fmt.Sprintf("channel-%d", n.Channel)})
	if errors.Is(err, webpush.ErrGone) {
		if err := p.st.Unsubscribe(sub.session); err != nil {
			p.log.Error("a subscription that has ended could not be removed", "error", err)
		}
	}
	return err
}

// deliver sends a notification, again if the push service cannot take it now.
func (p *pusher) deliver(sub subscription, n notice) {
	for try := 1; ; try++ {
		err := p.send(sub, n)
		if p.ctx.Err() != nil {
			return
		}
		p.note(sub.uid, err)
		var se *webpush.StatusError
		if !errors.As(err, &se) || !se.Temporary() || try == pushTries {
			return
		}
		if !p.wait(max(se.RetryAfter, p.retry<<(try-1))) {
			return
		}
		// It may have been read, or notifications turned off, while waiting.
		still, err := p.st.Subscriptions(n.Message, []string{sub.uid})
		if err != nil {
			p.log.Error("the subscriptions for notifications could not be read", "error", err)
			return
		}
		found := false
		for _, s := range still {
			found = found || s.Endpoint == sub.Endpoint
		}
		if !found {
			return
		}
	}
}

// note logs when the notifications stop working and when they work again.
// While the internet is down there would otherwise be a line for each.
func (p *pusher) note(uid string, err error) {
	if errors.Is(err, webpush.ErrGone) {
		err = nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case err != nil && !p.failing:
		p.log.Warn("a notification could not be sent; those that follow are not logged until it works again", "user", uid, "error", err)
	case err == nil && p.failing:
		p.log.Info("notifications can be sent again")
	}
	p.failing = err != nil
}

// subscription is a browser that wants notifications.
type subscription struct {
	webpush.Subscription
	session, uid string
}

const subscriptionColumns = "SELECT p.endpoint, p.p256dh, p.auth, p.session, s.uid FROM push p JOIN sessions s ON s.id = p.session "

func scanSubscription(row interface{ Scan(...any) error }) (subscription, error) {
	var v subscription
	err := row.Scan(&v.Endpoint, &v.Keys.P256dh, &v.Keys.Auth, &v.session, &v.uid)
	return v, err
}

// Subscriptions returns the browsers of those among uids who have not read a
// message and still may.
func (s *store) Subscriptions(message int64, uids []string) ([]subscription, error) {
	b, err := json.Marshal(uids)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(subscriptionColumns+`JOIN people e ON e.uid = s.uid JOIN messages m ON m.id = ? JOIN members x ON x.channel = m.channel AND x.uid = s.uid
		WHERE s.expires >= ? AND e.active AND NOT m.deleted AND x.last_read < m.id AND s.uid IN (SELECT value FROM json_each(?))`, message, s.now().Unix(), string(b))
	return collect(rows, err, func(r *sql.Rows) (subscription, error) { return scanSubscription(r) })
}

// Subscribe saves the browser that a session is in. The subscription ends with
// the session: when the person signs out or the account is disabled.
func (s *store) Subscribe(session string, sub webpush.Subscription) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM push WHERE endpoint = ?", sub.Endpoint); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT OR REPLACE INTO push (session, endpoint, p256dh, auth) VALUES (?, ?, ?, ?)", session, sub.Endpoint, sub.Keys.P256dh, sub.Keys.Auth)
		return err
	})
}

// Unsubscribe removes a session's browser.
func (s *store) Unsubscribe(session string) error {
	_, err := s.db.Exec("DELETE FROM push WHERE session = ?", session)
	return err
}

// Subscription returns a session's browser.
func (s *store) Subscription(session string) (subscription, error) {
	v, err := scanSubscription(s.db.QueryRow(subscriptionColumns+"WHERE p.session = ?", session))
	if errors.Is(err, sql.ErrNoRows) {
		return v, errNotFound
	}
	return v, err
}

// pushKey gives the key that the browser needs to subscribe. It is empty if
// the chat cannot send notifications.
func (s *server) pushKey(w http.ResponseWriter, _ *http.Request, _ string) {
	key := ""
	if s.push != nil {
		key = s.push.key
	}
	weblogin.WriteJSON(w, http.StatusOK, map[string]string{"key": key})
}

func (s *server) subscribePush(w http.ResponseWriter, r *http.Request, uid string) {
	var v webpush.Subscription
	if !s.input(w, r, &v) {
		return
	}
	if err := v.Check(); err != nil {
		s.log.Warn("a subscription for notifications was refused", "user", uid, "error", err)
		s.fail(w, badRequest("Notifications cannot be sent to this browser."))
		return
	}
	if err := s.st.Subscribe(s.auth.SessionID(r), v); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) unsubscribePush(w http.ResponseWriter, r *http.Request, _ string) {
	if err := s.st.Unsubscribe(s.auth.SessionID(r)); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// testPush sends a notification to the browser that asks, and says how it went.
func (s *server) testPush(w http.ResponseWriter, r *http.Request, uid string) {
	sub, err := s.st.Subscription(s.auth.SessionID(r))
	if errors.Is(err, errNotFound) || s.push == nil {
		err = badRequest("Notifications are not turned on in this browser.")
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.push.send(sub, notice{Title: "The chat", Body: "Notifications work"}); err != nil {
		s.log.Warn("a test notification could not be sent", "user", uid, "error", err)
		s.fail(w, badRequest("The notification could not be sent. The chat may not be able to reach the internet."))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// manifest lets the page be put on a phone's home screen. An iPhone only gives
// notifications to pages that are.
func (s *server) manifest(w http.ResponseWriter, _ *http.Request) {
	icon := func(size string) map[string]string {
		return map[string]string{"src": "/static/icon-" + size + ".png", "sizes": size + "x" + size, "type": "image/png", "purpose": "any"}
	}
	maskable := icon("512")
	maskable["purpose"] = "maskable"
	b, err := json.Marshal(map[string]any{"id": "/", "name": s.company + " chat", "short_name": "Chat", "start_url": "/", "scope": "/", "display": "standalone",
		"background_color": "#ffffff", "theme_color": "#0969da", "icons": []map[string]string{icon("192"), icon("512"), maskable}})
	if err != nil {
		s.fail(w, err)
		return
	}
	weblogin.SecurityHeaders(w.Header())
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}
