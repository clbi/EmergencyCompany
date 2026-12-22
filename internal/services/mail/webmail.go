package mail

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

// passwordLife is how long the webmail uses a password before it gets a new one.
const passwordLife = 24 * time.Hour

// passwords are the webmail's own passwords to the people's mailboxes. Nobody
// sees them: the proxy puts them in the requests to Roundcube, and Roundcube
// signs in to the mail server with them. They are only kept in memory.
type passwords struct {
	make func(ctx context.Context, user string) (string, error)

	mu sync.Mutex
	m  map[string]*password
}

type password struct {
	mu    sync.Mutex
	value string
	until time.Time
}

func (p *passwords) get(ctx context.Context, user string, now time.Time) (string, error) {
	p.mu.Lock()
	if p.m == nil {
		p.m = map[string]*password{}
	}
	e := p.m[user]
	if e == nil {
		e = &password{}
		p.m[user] = e
	}
	p.mu.Unlock()
	// A page makes many requests at once; only the first one makes a password.
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.value != "" && now.Before(e.until) {
		return e.value, nil
	}
	v, err := p.make(ctx, user)
	if err != nil {
		return "", err
	}
	e.value, e.until = v, now.Add(passwordLife)
	return v, nil
}

// web is the webmail, behind the company's sign-in.
func (s *server) web() http.Handler {
	mux := http.NewServeMux()
	s.auth.Register(mux)
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /signed-out", func(w http.ResponseWriter, _ *http.Request) {
		weblogin.SecurityHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Signed out</title><p>You are signed out of the webmail. <a href="/">Sign in again</a>.</p>`)
	})
	mux.HandleFunc("/", s.webmail)
	return mux
}

// healthz answers OK when the mail server has its settings and the webmail answers.
func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	if st := s.status(); !st.Ready {
		http.Error(w, st.Problem, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.Webmail+"/", nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, "the webmail is starting", http.StatusServiceUnavailable)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "the webmail answers "+resp.Status, http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok")
}

// webmail passes the request on to Roundcube with the person's name and
// password. Roundcube's plugin http_authentication signs in with them.
func (s *server) webmail(w http.ResponseWriter, r *http.Request) {
	user := s.auth.User(r)
	if user == "" {
		if r.Method != http.MethodGet || r.Header.Get("X-Requested-With") != "" {
			http.Error(w, "You are signed out. Reload the page.", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.URL.Query().Get("_task") == "logout" {
		s.auth.End(w, r)
		http.Redirect(w, r, "/signed-out", http.StatusFound)
		return
	}
	if st := s.status(); !st.Ready {
		http.Error(w, "The mail server is starting. Try again in a while.", http.StatusServiceUnavailable)
		return
	}
	pw, err := s.passwords.get(r.Context(), user, time.Now())
	if err != nil {
		s.log.Warn("no sign-in to the mailbox", "user", user, "error", err)
		http.Error(w, "Your mailbox could not be opened. Try again in a while.", http.StatusBadGateway)
		return
	}
	out := r.Clone(r.Context())
	out.SetBasicAuth(user+"@"+s.cfg.Domain, pw)
	prefix := cookiePrefix(user)
	out.Header.Del("Cookie")
	for _, c := range r.Cookies() {
		if name, ok := strings.CutPrefix(c.Name, prefix); ok {
			out.AddCookie(&http.Cookie{Name: name, Value: c.Value})
		}
	}
	s.proxy.ServeHTTP(&cookieWriter{ResponseWriter: w, prefix: prefix}, out)
}

// cookiePrefix keeps the Roundcube sessions of different people in the same
// browser apart. Otherwise the next person to sign in would come to the
// previous one's mailbox.
func cookiePrefix(user string) string {
	h := sha256.Sum256([]byte(user))
	return "rc_" + hex.EncodeToString(h[:6]) + "_"
}

// cookieWriter puts the prefix on the cookies in the answer.
type cookieWriter struct {
	http.ResponseWriter
	prefix string
	done   bool
}

func (c *cookieWriter) WriteHeader(code int) {
	if !c.done {
		c.done = true
		h := c.Header()
		for i, v := range h["Set-Cookie"] {
			h["Set-Cookie"][i] = c.prefix + v
		}
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *cookieWriter) Write(b []byte) (int, error) {
	if !c.done {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap lets the proxy flush the answer.
func (c *cookieWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
