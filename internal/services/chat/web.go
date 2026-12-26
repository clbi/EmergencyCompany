package chat

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/weblogin"
)

const (
	cookie = "ec_chat"
	// sessionTTL is long, so that a phone does not have to sign in every day.
	// An account that is disabled is signed out by the sync.
	sessionTTL = 30 * 24 * time.Hour
	// heartbeat keeps the open streams alive through proxies, and is how often
	// it is checked that the page is still signed in.
	heartbeat = 20 * time.Second
	// maxJSON is the largest request: a message of maxText characters where
	// each is written as \uXXXX pairs fits.
	maxJSON = 256 << 10
)

//go:embed static
var static embed.FS

var page = template.Must(template.ParseFS(static, "static/chat.html"))

type server struct {
	company   string
	st        *store
	dir       directory
	hub       *hub
	auth      *weblogin.Auth
	push      *pusher // nil: no notifications when the page is closed
	log       *slog.Logger
	heartbeat time.Duration
	limit     *limiter

	syncMu sync.Mutex
	// synced is set once the directory has been read since the start.
	synced atomic.Bool
}

func newServer(company string, st *store, dir directory, oidc *oidcclient.Client, log *slog.Logger) *server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &server{company: company, st: st, dir: dir, hub: newHub(), auth: weblogin.New(oidc, nil, cookie, log), log: log, heartbeat: heartbeat, limit: newLimiter()}
	s.auth.KeepSessions(sessions{st, s}, sessionTTL)
	return s
}

// sessions is the store's sessions. The directory is read at each sign-in:
// the account may be new, and the user name may have been someone else's until
// just now, whose messages the new person must not see.
type sessions struct {
	*store
	s *server
}

func (x sessions) SaveSession(id, uid string, expires time.Time) error {
	failed := x.s.sync()
	if p, err := x.Person(uid); err != nil || !p.Active {
		if failed != nil {
			return failed
		}
		return errors.New("the account is not in the directory, or is disabled")
	}
	// Someone the chat already knows can sign in while the directory is down.
	return x.store.SaveSession(id, uid, expires)
}

// sync reads the directory. If it does not answer the chat goes on with what
// it knows.
func (s *server) sync() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	people, groups, err := s.dir.Read()
	if err != nil {
		return err
	}
	// A new company has nobody in the directory yet. Later on an empty list is
	// a fault, and would sign everyone out.
	if len(people) == 0 {
		known, err := s.st.People()
		if err != nil {
			return err
		}
		if slices.ContainsFunc(known, func(p Person) bool { return p.Active }) {
			return errors.New("the directory is empty")
		}
	}
	changed, out, err := s.st.Sync(people, groups)
	if err != nil {
		return err
	}
	s.synced.Store(true)
	for _, uid := range out {
		s.log.Info("signed out, the account is disabled or deleted", "user", uid)
	}
	s.hub.drop(out...)
	if changed {
		s.hub.changed()
	}
	return nil
}

func (s *server) syncLoop(ctx context.Context, every time.Duration) {
	failed := false
	for {
		err := s.sync()
		switch {
		case err != nil && !failed:
			s.log.Error("the directory could not be read; the chat goes on with the people and groups it knows", "error", err)
		case err == nil && failed:
			s.log.Info("the directory can be read again")
		}
		failed = err != nil
		wait := every
		if failed {
			wait = min(every, 15*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// sweepLoop removes files that nobody can see any more.
func (s *server) sweepLoop(ctx context.Context) {
	for {
		if err := s.st.Sweep(); err != nil {
			s.log.Error("old files could not be removed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sweepEvery):
		}
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	s.auth.Register(mux)
	mux.HandleFunc("GET /healthz", s.health)
	// The page itself finds out which channel the address is about.
	for _, p := range []string{"GET /{$}", "GET /channels/{id}", "GET /people/{uid}"} {
		mux.HandleFunc(p, s.auth.Page(s.start))
	}
	mux.HandleFunc("GET /static/{file}", asset)
	// A service worker only looks after the addresses below its own.
	mux.HandleFunc("GET /sw.js", func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("file", "sw.js"); asset(w, r) })
	mux.HandleFunc("GET /manifest.webmanifest", s.manifest)
	mux.HandleFunc("GET /api/events", s.auth.API(s.events))
	mux.HandleFunc("GET /api/state", s.auth.API(s.state))
	mux.HandleFunc("POST /api/channels", s.change(s.createChannel))
	mux.HandleFunc("PUT /api/channels/{id}", s.change(s.updateChannel))
	mux.HandleFunc("POST /api/channels/{id}/members", s.change(s.addMembers))
	mux.HandleFunc("DELETE /api/channels/{id}/members/{uid}", s.change(s.removeMember))
	mux.HandleFunc("POST /api/channels/{id}/read", s.change(s.read))
	mux.HandleFunc("GET /api/channels/{id}/messages", s.auth.API(s.messages))
	mux.HandleFunc("POST /api/channels/{id}/messages", s.change(s.post))
	mux.HandleFunc("PUT /api/messages/{id}", s.change(s.edit))
	mux.HandleFunc("DELETE /api/messages/{id}", s.change(s.delete))
	mux.HandleFunc("PUT /api/messages/{id}/reactions", s.change(s.react))
	mux.HandleFunc("GET /api/push", s.auth.API(s.pushKey))
	mux.HandleFunc("PUT /api/push", s.change(s.subscribePush))
	mux.HandleFunc("DELETE /api/push", s.change(s.unsubscribePush))
	mux.HandleFunc("POST /api/push/test", s.change(s.testPush))
	mux.HandleFunc("POST /api/files", s.change(s.upload))
	mux.HandleFunc("DELETE /api/files/{id}", s.change(s.dropFile))
	mux.HandleFunc("DELETE /api/sessions", s.change(s.signOutEverywhere))
	mux.HandleFunc("GET /files/{id}", s.auth.Page(s.file))
	mux.HandleFunc("POST /api/search", s.change(s.search))
	mux.HandleFunc("POST /api/direct", s.change(s.direct))
	return mux
}

// change is for the requests that change something, or are as heavy.
func (s *server) change(fn func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return s.auth.API(func(w http.ResponseWriter, r *http.Request, uid string) {
		if !s.limit.allow(uid) {
			w.Header().Set("Retry-After", "5")
			weblogin.WriteJSON(w, http.StatusTooManyRequests, map[string]string{"error": "That was too much at once. Wait a few seconds and try again."})
			return
		}
		fn(w, r, uid)
	})
}

// signOutEverywhere ends the person's sessions on all devices, for example
// when a phone has been lost. The sessions are long, and a new passkey or
// password does not end them.
func (s *server) signOutEverywhere(w http.ResponseWriter, r *http.Request, uid string) {
	if err := s.st.DeleteSessions(uid); err != nil {
		s.fail(w, err)
		return
	}
	s.hub.drop(uid)
	s.auth.End(w, r)
	s.log.Info("signed out on all devices", "user", uid)
	w.WriteHeader(http.StatusNoContent)
}

// health tells the conductor whether the chat works. Nobody can sign in before
// the directory has been read.
func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	if !s.synced.Load() {
		http.Error(w, "the directory has not been read yet, see the log", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}

func asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	b, err := static.ReadFile(path.Join("static", path.Base(name)))
	if err != nil || strings.HasSuffix(name, ".html") {
		http.NotFound(w, r)
		return
	}
	weblogin.SecurityHeaders(w.Header())
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (s *server) start(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, struct{ Company string }{s.company}); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

// fail answers with the error. Faults in the chat are logged and not shown.
func (s *server) fail(w http.ResponseWriter, err error) {
	code, msg := http.StatusInternalServerError, "Something went wrong in the chat. Try again in a while."
	var bad badRequest
	switch {
	case errors.As(err, &bad):
		code, msg = http.StatusBadRequest, bad.Error()
	case errors.Is(err, errNotFound):
		code, msg = http.StatusNotFound, errNotFound.Error()
	case errors.Is(err, errForbidden):
		code, msg = http.StatusForbidden, errForbidden.Error()
	default:
		s.log.Error("a request failed", "error", err)
	}
	weblogin.WriteJSON(w, code, map[string]string{"error": msg})
}

// input reads the request's JSON into v.
func (s *server) input(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON)).Decode(v); err != nil {
		s.fail(w, badRequest("The request is not valid."))
		return false
	}
	return true
}

// id is the number in the address. 0 is never a channel or a message.
func id(r *http.Request) int64 {
	n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return n
}

// State is everything the page needs to begin with.
type State struct {
	Me       Person    `json:"me"`
	People   []Person  `json:"people"`
	Channels []Channel `json:"channels"`
	// Reactions are the ones there are to choose among.
	Reactions []string `json:"reactions"`
}

func (s *server) state(w http.ResponseWriter, _ *http.Request, uid string) {
	out := State{Reactions: reactions}
	var err error
	if out.Me, err = s.st.Person(uid); err != nil {
		s.fail(w, err)
		return
	}
	if out.People, err = s.st.People(); err != nil {
		s.fail(w, err)
		return
	}
	if out.Channels, err = s.st.Channels(uid); err != nil {
		s.fail(w, err)
		return
	}
	weblogin.WriteJSON(w, http.StatusOK, out)
}

// events is an open stream (Server-Sent Events) with what happens. The page
// asks for the state each time the stream opens, so nothing is missed.
func (s *server) events(w http.ResponseWriter, r *http.Request, uid string) {
	sub := s.hub.subscribe(uid)
	defer s.hub.unsubscribe(sub)
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	send := func(text string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err := io.WriteString(w, text)
		return err == nil && rc.Flush() == nil
	}
	if !send("retry: 2000\nevent: ready\ndata: {}\n\n") {
		return
	}
	tick := time.NewTicker(s.heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b, ok := <-sub.ch:
			if !ok || !send("data: "+string(b)+"\n\n") {
				return
			}
		case <-tick.C:
			if s.auth.User(r) != uid || !send(": still here\n\n") {
				return
			}
		}
	}
}

// changedFor tells people that their channels have changed. An open channel is
// in everyone's list.
func (s *server) changedFor(c Channel, more ...string) {
	if c.Kind == kindOpen {
		s.hub.changed()
		return
	}
	s.hub.send(event{Type: "state"}, append(slices.Clone(c.Members), more...)...)
}

func (s *server) createChannel(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct {
		Kind, Name, Topic string
		Members           []string
	}
	if !s.input(w, r, &v) {
		return
	}
	c, err := s.st.CreateChannel(uid, v.Kind, v.Name, v.Topic, v.Members)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("channel created", "user", uid, "channel", c.ID, "kind", c.Kind)
	s.changedFor(c)
	weblogin.WriteJSON(w, http.StatusCreated, c)
}

func (s *server) direct(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct{ Members []string }
	if !s.input(w, r, &v) {
		return
	}
	c, err := s.st.Direct(uid, v.Members)
	if err != nil {
		s.fail(w, err)
		return
	}
	weblogin.WriteJSON(w, http.StatusOK, c)
}

func (s *server) updateChannel(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct {
		Name, Topic string
		Archived    bool
	}
	if !s.input(w, r, &v) {
		return
	}
	c, err := s.st.UpdateChannel(uid, id(r), v.Name, v.Topic, v.Archived)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("channel changed", "user", uid, "channel", c.ID, "archived", c.Archived)
	s.changedFor(c)
	weblogin.WriteJSON(w, http.StatusOK, c)
}

func (s *server) addMembers(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct{ Members []string }
	if !s.input(w, r, &v) {
		return
	}
	c, err := s.st.AddMembers(uid, id(r), v.Members)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("added to channel", "user", uid, "channel", c.ID, "members", v.Members)
	s.changedFor(c)
	weblogin.WriteJSON(w, http.StatusOK, c)
}

func (s *server) removeMember(w http.ResponseWriter, r *http.Request, uid string) {
	who := r.PathValue("uid")
	c, err := s.st.Channel(uid, id(r))
	if err == nil {
		err = s.st.RemoveMember(uid, c.ID, who)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("removed from channel", "user", uid, "channel", c.ID, "member", who)
	s.changedFor(c, who)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) read(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct{ Message int64 }
	if !s.input(w, r, &v) {
		return
	}
	last, err := s.st.Read(uid, id(r), v.Message)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.hub.send(event{Type: "read", Channel: id(r), LastRead: last}, uid)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) messages(w http.ResponseWriter, r *http.Request, uid string) {
	num := func(k string) int64 { n, _ := strconv.ParseInt(r.URL.Query().Get(k), 10, 64); return n }
	p, err := s.st.Messages(uid, id(r), num("before"), num("after"))
	if err != nil {
		s.fail(w, err)
		return
	}
	weblogin.WriteJSON(w, http.StatusOK, p)
}

func (s *server) post(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct {
		Text    string
		ReplyTo int64
		Files   []string // the ids of uploaded files
		Nonce   string
	}
	if !s.input(w, r, &v) {
		return
	}
	m, c, isNew, err := s.st.Post(uid, id(r), v.Text, v.ReplyTo, v.Files, v.Nonce)
	if err != nil {
		s.fail(w, err)
		return
	}
	if isNew {
		// The first message makes a conversation visible to the others.
		if c.Kind == kindDirect && c.LastMessage == 0 {
			s.changedFor(c)
		}
		to := toNotify(m, c)
		s.hub.send(event{Type: "message", Message: &m, Notify: to}, c.Members...)
		s.push.notify(m, c, to)
	}
	weblogin.WriteJSON(w, http.StatusOK, m)
}

func (s *server) edit(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct{ Text string }
	if !s.input(w, r, &v) {
		return
	}
	m, c, err := s.st.Edit(uid, id(r), v.Text)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.hub.send(event{Type: "message", Message: &m}, c.Members...)
	weblogin.WriteJSON(w, http.StatusOK, m)
}

func (s *server) delete(w http.ResponseWriter, r *http.Request, uid string) {
	m, c, err := s.st.Delete(uid, id(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("message deleted", "user", uid, "message", m.ID, "channel", m.Channel, "author", m.Author)
	s.hub.send(event{Type: "message", Message: &m}, c.Members...)
	weblogin.WriteJSON(w, http.StatusOK, m)
}
