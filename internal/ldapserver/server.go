// Package ldapserver is the protocol part of an LDAP server that is only read:
// sign-in with a password, search and "who am I" (RFC 4511, 4513 and 4532). What is
// in the directory is up to the Handler.
//
// Anyone on the network can connect, so what a stranger can make the server do is
// limited: how long a message may be, how long it may take, how many connections
// an address may have and how many passwords are checked at a time.
package ldapserver

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

// Handler is the directory. Its methods are called from several connections at the
// same time, but for one connection only one at a time.
type Handler interface {
	// Bind checks a name and a password and returns the DN of who signed in. The
	// password is never empty: a client that sends none is anonymous or refused
	// before this.
	Bind(name, password string) (dn string, ok bool)
	// Search calls send for each entry found. boundDN is who signed in on the
	// connection, or "" for a stranger. When send returns an error the client is
	// gone and the search can stop.
	Search(boundDN string, r *SearchRequest, send func(Entry) error) Code
}

// limits are what a client may use. Only the tests change them.
type limits struct {
	strangerMessage int           // longest message before sign-in
	message         int           // longest message after sign-in
	timeout         time.Duration // for a message, an answer, and a stranger's silence
	perAddress      int           // connections from one address
	checks          int           // passwords checked at the same time
}

// Server answers LDAP requests. The same server can listen in several places.
type Server struct {
	handler Handler
	log     *slog.Logger
	limits  limits
	checks  chan struct{}
	done    chan struct{}
	wg      sync.WaitGroup

	mu        sync.Mutex
	closed    bool
	open      map[io.Closer]struct{} // listeners and connections
	addresses map[netip.Prefix]*address
	warned    time.Time
}

// address is what is known about an address with open connections.
type address struct {
	conns int
	// check is held while one of the address's passwords is checked. Someone who
	// guesses passwords then waits in their own queue instead of everyone's.
	check chan struct{}
}

// New creates a server.
func New(h Handler, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return newServer(h, log, limits{
		strangerMessage: 16 << 10,
		message:         256 << 10,
		timeout:         30 * time.Second,
		perAddress:      200,
		checks:          max(2, runtime.NumCPU()),
	})
}

func newServer(h Handler, log *slog.Logger, l limits) *Server {
	return &Server{handler: h, log: log, limits: l, checks: make(chan struct{}, l.checks), done: make(chan struct{}),
		open: map[io.Closer]struct{}{}, addresses: map[netip.Prefix]*address{}}
}

// Serve answers the connections to l until Close, and then returns nil. For LDAPS, l
// is a listener from tls.NewListener.
func (s *Server) Serve(l net.Listener) error {
	if !s.track(l) {
		_ = l.Close()
		return nil
	}
	defer s.untrack(l)
	for {
		c, err := l.Accept()
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// For example too many open files, which passes.
			s.log.Warn("could not accept a connection", "error", err)
			select {
			case <-s.done:
				return nil
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		a := s.admit(c)
		if a == nil {
			_ = c.Close()
			continue
		}
		go func() {
			defer s.wg.Done()
			defer s.release(c)
			(&conn{s: s, c: c, address: a}).serve()
		}()
	}
}

// Close stops listening, closes all connections and waits for them to end.
func (s *Server) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	for c := range s.open {
		// A TLS connection's Close can wait for a client that does not read.
		if nc, ok := c.(net.Conn); ok {
			_ = nc.SetDeadline(time.Now())
		}
		go func() { _ = c.Close() }()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) track(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.open[c] = struct{}{}
	return true
}

func (s *Server) untrack(c io.Closer) {
	s.mu.Lock()
	delete(s.open, c)
	s.mu.Unlock()
	_ = c.Close()
}

// clientKey is the client's address. A computer with IPv6 can use any address in
// its /64.
func clientKey(c net.Conn) netip.Prefix {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Prefix{}
	}
	ip := ap.Addr().Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// admit counts the connection, or returns nil when it is one too many.
func (s *Server) admit(c net.Conn) *address {
	key := clientKey(c)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	a := s.addresses[key]
	if a == nil {
		a = &address{check: make(chan struct{}, 1)}
		s.addresses[key] = a
	}
	if a.conns >= s.limits.perAddress {
		// Not one line per connection: that would fill the log instead.
		if time.Since(s.warned) > time.Minute {
			s.warned = time.Now()
			s.log.Warn("too many connections from one address", "address", key.Addr().String(), "limit", s.limits.perAddress)
		}
		return nil
	}
	a.conns++
	s.open[c] = struct{}{}
	s.wg.Add(1)
	return a
}

func (s *Server) release(c net.Conn) {
	key := clientKey(c)
	s.mu.Lock()
	if a := s.addresses[key]; a != nil {
		if a.conns--; a.conns == 0 {
			delete(s.addresses, key)
		}
	}
	s.mu.Unlock()
	s.untrack(c)
}

// conn is a connection. Its requests are answered one at a time, in order.
type conn struct {
	s       *Server
	c       net.Conn
	address *address
	r       *bufio.Reader
	w       *bufio.Writer
	dn      string // who signed in, "" for a stranger
}

// deadlineWriter gives the client a time to take each piece of an answer.
type deadlineWriter struct {
	c       net.Conn
	timeout time.Duration
}

func (w deadlineWriter) Write(b []byte) (int, error) {
	if err := w.c.SetWriteDeadline(time.Now().Add(w.timeout)); err != nil {
		return 0, err
	}
	return w.c.Write(b)
}

func (c *conn) serve() {
	defer func() {
		if p := recover(); p != nil {
			c.s.log.Error("a request failed", "error", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	c.r = bufio.NewReader(c.c)
	c.w = bufio.NewWriter(deadlineWriter{c.c, c.s.limits.timeout})
	for {
		m, err := c.read()
		if err == nil {
			if m.op == opUnbind {
				return
			}
			err = c.answer(m)
		}
		if errors.Is(err, errMalformed) {
			_ = c.write(0, encodeResult(opExtendedResult, ProtocolError, err.Error(), tlv(tagResponseName, []byte(oidNotice))))
			_ = c.w.Flush()
			return
		}
		if err := errors.Join(err, c.w.Flush()); err != nil {
			return
		}
	}
}

func (c *conn) read() (message, error) {
	limit := c.s.limits.strangerMessage
	if c.dn != "" {
		limit = c.s.limits.message
		// Services keep their connection open between requests. Whether the other
		// side is still there is seen by TCP keep-alive.
		if err := c.c.SetReadDeadline(time.Time{}); err != nil {
			return message{}, err
		}
		if _, err := c.r.Peek(1); err != nil {
			return message{}, err
		}
	}
	if err := c.c.SetReadDeadline(time.Now().Add(c.s.limits.timeout)); err != nil {
		return message{}, err
	}
	b, err := readMessage(c.r, limit)
	if err != nil {
		return message{}, err
	}
	m, err := parseMessage(b)
	if err != nil || m.id == 0 && m.op != opUnbind {
		return message{}, errMalformed
	}
	return m, nil
}

func (c *conn) write(id int, op []byte) error {
	_, err := c.w.Write(encodeMessage(id, op))
	return err
}

func (c *conn) answer(m message) error {
	result := func(op byte, code Code, text string) error { return c.write(m.id, encodeResult(op, code, text)) }
	const missingControl = "a critical control is not supported"
	switch m.op {
	case opAbandon:
		return nil // the request has already been answered
	case opBind:
		c.dn = "" // also when the new sign-in fails (RFC 4513 section 4)
		if m.critical {
			return result(opBindResponse, UnavailableCriticalExtension, missingControl)
		}
		r, err := parseBind(m.body)
		switch {
		case err != nil:
			return result(opBindResponse, ProtocolError, err.Error())
		case r.version != 3:
			return result(opBindResponse, ProtocolError, "only LDAP version 3 is supported")
		case !r.simple:
			return result(opBindResponse, AuthMethodNotSupported, "only simple bind is supported")
		case r.password == "" && r.name == "":
			return result(opBindResponse, Success, "")
		case r.password == "":
			// Many programs believe that a sign-in without a password succeeded if
			// it is treated as anonymous (RFC 4513 section 5.1.2).
			return result(opBindResponse, InvalidCredentials, "")
		}
		dn, ok, err := c.check(r)
		switch {
		case err != nil:
			return result(opBindResponse, Unavailable, err.Error())
		case !ok || dn == "":
			return result(opBindResponse, InvalidCredentials, "")
		}
		c.dn = dn
		return result(opBindResponse, Success, "")
	case opSearch:
		if m.critical {
			return result(opSearchDone, UnavailableCriticalExtension, missingControl)
		}
		r, err := parseSearch(m.body)
		if err != nil {
			return result(opSearchDone, ProtocolError, err.Error())
		}
		var gone error
		code := c.s.handler.Search(c.dn, r, func(e Entry) error {
			if gone == nil {
				gone = c.write(m.id, encodeEntry(e, r.TypesOnly))
			}
			return gone
		})
		return errors.Join(gone, result(opSearchDone, code, ""))
	case opExtended:
		if m.critical {
			return result(opExtendedResult, UnavailableCriticalExtension, missingControl)
		}
		p := &parser{b: m.body}
		if p.str(tagRequestName) != oidWhoAmI {
			return result(opExtendedResult, ProtocolError, "the extended operation is not supported")
		}
		who := ""
		if c.dn != "" {
			who = "dn:" + c.dn
		}
		return c.write(m.id, encodeResult(opExtendedResult, Success, "", tlv(tagResponseValue, []byte(who))))
	}
	if op, ok := refused[m.op]; ok {
		return result(op, UnwillingToPerform, "the directory can only be read and searched here")
	}
	return errMalformed
}

// check lets the handler check a password. Checking one is made to cost memory and
// time, so only a few are checked at once, and one at a time from each address.
func (c *conn) check(r bindRequest) (dn string, ok bool, err error) {
	for _, turn := range []chan struct{}{c.address.check, c.s.checks} {
		select {
		case turn <- struct{}{}:
			defer func() { <-turn }()
		case <-c.s.done:
			return "", false, errors.New("the server is stopping")
		}
	}
	dn, ok = c.s.handler.Bind(r.name, r.password)
	return dn, ok, nil
}
