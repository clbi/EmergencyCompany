package ldapserver

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// directory is a small directory with one person who can sign in.
type directory struct {
	entries []Entry
	bind    func(name, password string) (string, bool)
}

func (d *directory) Bind(name, password string) (string, bool) {
	if d.bind != nil {
		return d.bind(name, password)
	}
	return "uid=" + name, name == "alice" && password == "secret"
}

func (d *directory) Search(dn string, r *SearchRequest, send func(Entry) error) Code {
	if dn == "" {
		return InsufficientAccessRights
	}
	for _, e := range d.entries {
		if r.Filter.Match(e.Attrs) {
			if err := send(e); err != nil {
				return Unavailable
			}
		}
	}
	return Success
}

var testLimits = limits{strangerMessage: 1 << 10, message: 64 << 10, timeout: 5 * time.Second, perAddress: 50, checks: 4}

func start(t *testing.T, d *directory, l limits) (string, *Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(d, slog.New(slog.DiscardHandler), l)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	t.Cleanup(func() {
		s.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		if len(s.addresses) != 0 || len(s.open) != 0 {
			t.Errorf("left behind after Close: %d addresses, %d connections", len(s.addresses), len(s.open))
		}
	})
	return ln.Addr().String(), s
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func request(id int, op byte, parts ...[]byte) []byte { return encodeMessage(id, tlv(op, parts...)) }

func bindMessage(id int, name, password string) []byte {
	return request(id, opBind, number(tagInteger, 3), octets(name), tlv(tagSimple, []byte(password)))
}

// answer reads one answer and returns its operation and result code.
func answer(t *testing.T, r *bufio.Reader) (message, Code) {
	t.Helper()
	b, err := readMessage(r, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.op == opSearchEntry {
		return m, 0
	}
	p := &parser{b: m.body}
	return m, Code(p.integer(tagEnumerated))
}

func waitClosed(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := io.Copy(io.Discard, c); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("the connection was not closed")
		}
	}
}

// go-ldap is an implementation by others, so it finds misunderstandings that our own
// encoder and decoder share.
func TestWithGoLDAP(t *testing.T) {
	long := strings.Repeat("å", 40000)
	addr, _ := start(t, &directory{entries: []Entry{
		{DN: "uid=alice", Attrs: map[string][]string{"uid": {"alice"}, "cn": {"Alice Andersson"}, "n": {"9"}, "member": {"a", "b"}, "empty": {""}}},
		{DN: "uid=bo", Attrs: map[string][]string{"uid": {"bo"}, "cn": {long}, "n": {"10"}}},
	}}, testLimits)
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	search := func(filter string, typesOnly bool, controls ...goldap.Control) ([]*goldap.Entry, error) {
		r, err := c.Search(goldap.NewSearchRequest("dc=x", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, typesOnly, filter, nil, controls))
		if err != nil {
			return nil, err
		}
		return r.Entries, nil
	}
	code := func(what string, err error, want uint16) {
		t.Helper()
		if !goldap.IsErrorWithCode(err, want) {
			t.Errorf("%s: %v, want code %d", what, err, want)
		}
	}
	_, err = search("(uid=*)", false)
	code("search before sign-in", err, goldap.LDAPResultInsufficientAccessRights)
	code("wrong password", c.Bind("alice", "wrong"), goldap.LDAPResultInvalidCredentials)
	if err := c.UnauthenticatedBind(""); err != nil {
		t.Errorf("anonymous: %v", err)
	}
	if who, err := c.WhoAmI(nil); err != nil || who.AuthzID != "" {
		t.Errorf("who is a stranger: %+v %v", who, err)
	}
	code("name without password", c.UnauthenticatedBind("alice"), goldap.LDAPResultInvalidCredentials)
	if err := c.Bind("alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if who, err := c.WhoAmI(nil); err != nil || who.AuthzID != "dn:uid=alice" {
		t.Errorf("who am I: %+v %v", who, err)
	}
	for filter, want := range map[string]string{
		"(uid=*)":                      "alice bo",
		"(UID=ALICE)":                  "alice",
		"(!(uid=alice))":               "bo",
		"(&(uid=*)(n>=10))":            "bo",
		"(n<=9)":                       "alice",
		"(cn=al*and*son)":              "alice",
		"(cn=*ice*)":                   "alice",
		"(cn=alice*alice*)":            "",
		"(|(member=b)(uid=bo))":        "alice bo",
		"(uid~=bo)":                    "bo",
		"(missing=x)":                  "",
		"(empty=)":                     "alice",
		"(uid:caseExactMatch:=alice)":  "",
		"(&(uid=alice)(!(missing=*)))": "alice",
	} {
		es, err := search(filter, false)
		var got []string
		for _, e := range es {
			got = append(got, e.GetAttributeValue("uid"))
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v, want %s", filter, got, err, want)
		}
	}
	es, err := search("(uid=bo)", false)
	if err != nil || es[0].DN != "uid=bo" || es[0].GetAttributeValue("cn") != long {
		t.Errorf("a long value did not survive: %v", err)
	}
	es, err = search("(uid=alice)", true)
	if err != nil || len(es[0].Attributes) != 5 || len(es[0].GetAttributeValues("member")) != 0 {
		t.Errorf("only names: %+v %v", es, err)
	}
	if _, err := search("(uid=*)", false, goldap.NewControlString("1.2.3", false, "")); err != nil {
		t.Errorf("an unknown control that is not critical: %v", err)
	}
	if _, err := search("(uid=*)", false, goldap.NewControlManageDsaIT(true)); err != nil {
		t.Errorf("ManageDsaIT: %v", err)
	}
	_, err = search("(uid=*)", false, goldap.NewControlString("1.2.3", true, ""))
	code("an unknown critical control", err, goldap.LDAPResultUnavailableCriticalExtension)

	code("add", c.Add(goldap.NewAddRequest("uid=x", nil)), goldap.LDAPResultUnwillingToPerform)
	code("delete", c.Del(goldap.NewDelRequest("uid=x", nil)), goldap.LDAPResultUnwillingToPerform)
	code("modify", c.Modify(goldap.NewModifyRequest("uid=x", nil)), goldap.LDAPResultUnwillingToPerform)
	code("rename", c.ModifyDN(goldap.NewModifyDNRequest("uid=x", "uid=y", true, "")), goldap.LDAPResultUnwillingToPerform)
	_, err = c.Compare("uid=x", "uid", "x")
	code("compare", err, goldap.LDAPResultUnwillingToPerform)
	_, err = c.PasswordModify(goldap.NewPasswordModifyRequest("", "", ""))
	code("an unknown extended operation", err, goldap.LDAPResultProtocolError)
	code("SASL", c.ExternalBind(), goldap.LDAPResultAuthMethodNotSupported)
	// A failed sign-in signs out whoever was signed in before.
	_, err = search("(uid=*)", false)
	code("search after a failed sign-in", err, goldap.LDAPResultInsufficientAccessRights)
}

// Windows writes all lengths in four octets, where others use one.
func TestLongFormLengths(t *testing.T) {
	addr, _ := start(t, &directory{}, testLimits)
	c := dial(t, addr)
	// bind as alice with "secret", message ID 1
	b, _ := hex.DecodeString("30840000001b" + "020101" + "608400000012" + "020103" + "0405" + hex.EncodeToString([]byte("alice")) + "8006" + hex.EncodeToString([]byte("secret")))
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	if m, code := answer(t, bufio.NewReader(c)); m.id != 1 || m.op != opBindResponse || code != Success {
		t.Fatalf("%+v %d", m, code)
	}
}

// Requests sent without waiting for the answers are answered in order, and a
// search never uses an earlier sign-in than the one before it.
func TestPipelined(t *testing.T) {
	addr, _ := start(t, &directory{}, testLimits)
	c := dial(t, addr)
	search := func(id int) []byte {
		return request(id, opSearch, octets(""), number(tagEnumerated, 2), number(tagEnumerated, 0), number(tagInteger, 0),
			number(tagInteger, 0), tlv(tagBoolean, []byte{0}), tlv(filterPresent, []byte("uid")), tlv(tagSequence))
	}
	_, err := c.Write(bytes.Join([][]byte{bindMessage(1, "alice", "secret"), search(2), encodeMessage(3, tlv(opAbandon, []byte{2})),
		bindMessage(4, "alice", "wrong"), search(5), encodeMessage(300, tlv(opUnbind))}, nil))
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	for _, want := range []struct {
		id   int
		code Code
	}{{1, Success}, {2, Success}, {4, InvalidCredentials}, {5, InsufficientAccessRights}} {
		if m, code := answer(t, r); m.id != want.id || code != want.code {
			t.Fatalf("answer %d with code %d, want %+v", m.id, code, want)
		}
	}
	waitClosed(t, c)
}

func TestMalformed(t *testing.T) {
	addr, _ := start(t, &directory{}, testLimits)
	deep := tlv(filterPresent, []byte("uid"))
	for range maxFilterDepth + 1 {
		deep = tlv(filterNot, deep)
	}
	search := func(filter []byte) []byte {
		return request(1, opSearch, octets(""), number(tagEnumerated, 2), number(tagEnumerated, 0), number(tagInteger, 0),
			number(tagInteger, 0), tlv(tagBoolean, []byte{0}), filter, tlv(tagSequence))
	}
	// The connection stays when it is clear which request the answer is to.
	c := dial(t, addr)
	r := bufio.NewReader(c)
	for name, b := range map[string][]byte{
		"too deep":            search(deep),
		"not of nothing":      search(tlv(filterNot)),
		"not of two":          search(tlv(filterNot, tlv(filterPresent), tlv(filterPresent))),
		"unknown filter":      search(tlv(0xaf)),
		"no substrings":       search(tlv(filterSubstrings, octets("uid"), tlv(tagSequence))),
		"start is not first":  search(tlv(filterSubstrings, octets("uid"), tlv(tagSequence, tlv(partAny, []byte("a")), tlv(partInitial, []byte("b"))))),
		"end is not last":     search(tlv(filterSubstrings, octets("uid"), tlv(tagSequence, tlv(partFinal, []byte("a")), tlv(partAny, []byte("b"))))),
		"search without body": request(1, opSearch),
		"bind without body":   request(1, opBind),
		"version 2":           request(1, opBind, number(tagInteger, 2), octets("alice"), tlv(tagSimple, []byte("secret"))),
	} {
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if m, code := answer(t, r); m.id != 1 || code != ProtocolError {
			t.Errorf("%s: %+v %d", name, m, code)
		}
	}
	for name, b := range map[string][]byte{
		"http":              []byte("GET / HTTP/1.1\r\n\r\n"),
		"tls":               {0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0},
		"message ID 0":      bindMessage(0, "alice", "secret"),
		"negative ID":       tlv(tagSequence, tlv(tagInteger, []byte{0xff}), tlv(opBind)),
		"unknown operation": request(1, 0x7e),
		"indefinite length": {0x30, 0x80, 2, 1, 1, 0, 0},
		"huge":              {0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		"too long":          bindMessage(1, "alice", strings.Repeat("x", testLimits.strangerMessage)),
		"inner too long":    {0x30, 5, 2, 0x84, 0xff, 0xff, 0xff},
	} {
		c := dial(t, addr)
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if m, code := answer(t, bufio.NewReader(c)); m.id != 0 || m.op != opExtendedResult || code != ProtocolError {
			t.Errorf("%s: %+v %d", name, m, code)
		}
		waitClosed(t, c)
	}
}

// A stranger who says nothing, or never finishes, is disconnected. Someone who has
// signed in may be silent, but must finish what they start.
func TestSilence(t *testing.T) {
	l := testLimits
	l.timeout = 300 * time.Millisecond
	addr, _ := start(t, &directory{}, l)
	waitClosed(t, dial(t, addr))
	half := dial(t, addr)
	_, _ = half.Write([]byte{0x30, 100, 2})
	waitClosed(t, half)

	c := dial(t, addr)
	r := bufio.NewReader(c)
	for id := 1; id < 3; id++ {
		if _, err := c.Write(bindMessage(id, "alice", "secret")); err != nil {
			t.Fatal(err)
		}
		if _, code := answer(t, r); code != Success {
			t.Fatal(code)
		}
		time.Sleep(3 * l.timeout)
	}
	_, _ = c.Write([]byte{0x30, 100})
	waitClosed(t, c)
}

// Someone who asks for a lot but does not read the answer is disconnected.
func TestDoesNotRead(t *testing.T) {
	l := testLimits
	l.timeout = 300 * time.Millisecond
	d := &directory{}
	for range 2000 {
		d.entries = append(d.entries, Entry{DN: "x", Attrs: map[string][]string{"uid": {strings.Repeat("x", 20000)}}})
	}
	addr, s := start(t, d, l)
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind("alice", "secret"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	raw := dial(t, addr)
	_, _ = raw.Write(append(bindMessage(1, "alice", "secret"), request(2, opSearch, octets(""), number(tagEnumerated, 2), number(tagEnumerated, 0),
		number(tagInteger, 0), number(tagInteger, 0), tlv(tagBoolean, []byte{0}), tlv(filterPresent, []byte("uid")), tlv(tagSequence))...))
	for i := 0; ; i++ {
		s.mu.Lock()
		n := len(s.addresses)
		s.mu.Unlock()
		if n == 0 && i > 5 {
			return
		}
		if i > 100 {
			t.Fatal("the connection is still open")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestConnectionsPerAddress(t *testing.T) {
	l := testLimits
	l.perAddress = 3
	addr, _ := start(t, &directory{}, l)
	works := func(c net.Conn) bool {
		_, _ = c.Write(bindMessage(1, "alice", "secret"))
		_, err := c.Read(make([]byte, 1))
		return err == nil
	}
	var conns []net.Conn
	for range l.perAddress {
		c := dial(t, addr)
		if !works(c) {
			t.Fatal("refused too early")
		}
		conns = append(conns, c)
	}
	if works(dial(t, addr)) {
		t.Fatal("one too many was accepted")
	}
	// Another address is not affected.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	if other, err := d.Dial("tcp", addr); err != nil {
		t.Logf("no second address here: %v", err)
	} else {
		if !works(other) {
			t.Error("another address was shut out")
		}
		_ = other.Close()
	}
	_ = conns[0].Close()
	for i := 0; !works(dial(t, addr)); i++ {
		if i > 100 {
			t.Fatal("the place was not given back")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Checking a password takes a lot of memory on purpose, so a stranger must not be
// able to start many checks at once, whether on one connection or on several.
func TestPasswordChecksAtOnce(t *testing.T) {
	var now, most atomic.Int32
	addr, _ := start(t, &directory{bind: func(string, string) (string, bool) {
		n := now.Add(1)
		defer now.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(time.Millisecond)
		return "", false
	}}, testLimits)
	var wg sync.WaitGroup
	for range 10 {
		c := dial(t, addr)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range 20 {
				_, _ = c.Write(bindMessage(id+1, "nobody", "guess"))
			}
			r := bufio.NewReader(c)
			for range 20 {
				if _, err := readMessage(r, 1<<10); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d passwords from one address were checked at once", most.Load())
	}
}

// A mistake in the directory ends one connection, not the server.
func TestPanic(t *testing.T) {
	addr, _ := start(t, &directory{bind: func(name, _ string) (string, bool) {
		if name == "bad" {
			panic("mistake")
		}
		return "uid=" + name, true
	}}, testLimits)
	c := dial(t, addr)
	_, _ = c.Write(bindMessage(1, "bad", "x"))
	waitClosed(t, c)
	c = dial(t, addr)
	_, _ = c.Write(bindMessage(1, "good", "x"))
	if _, code := answer(t, bufio.NewReader(c)); code != Success {
		t.Fatal(code)
	}
}

// Close does not wait for clients.
func TestClose(t *testing.T) {
	addr, s := start(t, &directory{}, testLimits)
	c := dial(t, addr)
	_, _ = c.Write(bindMessage(1, "alice", "secret"))
	answer(t, bufio.NewReader(c))
	begin := time.Now()
	s.Close()
	if time.Since(begin) > 2*time.Second {
		t.Fatal("Close waited")
	}
	waitClosed(t, c)
}

func TestNumbers(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 255, 256, 32767, 32768, 1<<31 - 1} {
		p := &parser{b: number(tagInteger, n)}
		if got := p.integer(tagInteger); got != n || p.err != nil || !p.empty() {
			t.Errorf("%d became %d, %v", n, got, p.err)
		}
	}
	for _, n := range []int{0, 127, 128, 255, 256, 65535, 65536} {
		p := &parser{b: octets(strings.Repeat("x", n))}
		if got := p.str(tagOctetString); len(got) != n || p.err != nil {
			t.Errorf("length %d became %d, %v", n, len(got), p.err)
		}
	}
}

// Whatever a stranger sends, the server must neither crash nor accept something it
// cannot use.
func FuzzMessage(f *testing.F) {
	f.Add(bindMessage(1, "alice", "secret"))
	f.Add(encodeMessage(2, tlv(opSearch, octets("dc=x"), number(tagEnumerated, 2), number(tagEnumerated, 0), number(tagInteger, 0), number(tagInteger, 0),
		tlv(tagBoolean, []byte{0}), tlv(filterAnd, tlv(filterNot, tlv(filterPresent, []byte("uid"))),
			tlv(filterSubstrings, octets("cn"), tlv(tagSequence, tlv(partInitial, []byte("a")), tlv(partFinal, []byte("b")))),
			tlv(filterGreater, octets("n"), octets("5"))), tlv(tagSequence, octets("cn")))))
	f.Add(tlv(tagSequence, number(tagInteger, 3), tlv(opExtended, tlv(tagRequestName, []byte(oidWhoAmI))),
		tlv(tagControls, tlv(tagSequence, octets("1.2.3"), tlv(tagBoolean, []byte{0xff})))))
	attrs := map[string][]string{"uid": {"alice"}, "cn": {"ab", ""}, "n": {"7"}}
	f.Fuzz(func(t *testing.T, b []byte) {
		body, err := readMessage(bufio.NewReader(bytes.NewReader(b)), 1<<16)
		if err != nil {
			return
		}
		m, err := parseMessage(body)
		if err != nil {
			return
		}
		_, _ = parseBind(m.body)
		if r, err := parseSearch(m.body); err == nil {
			if r.SizeLimit < 0 || r.Scope < BaseObject || r.Scope > WholeSubtree {
				t.Fatalf("%+v", r)
			}
			r.Filter.Match(attrs)
		}
	})
}
