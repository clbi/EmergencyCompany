package ldapserver

import (
	"slices"
	"strings"
)

// The operations' tags (RFC 4511 section 4.2 and on).
const (
	opBind           = 0x60
	opBindResponse   = 0x61
	opUnbind         = 0x42
	opSearch         = 0x63
	opSearchEntry    = 0x64
	opSearchDone     = 0x65
	opAbandon        = 0x50
	opExtended       = 0x77
	opExtendedResult = 0x78
)

// refused are the operations that are answered with "unwilling to perform", with
// the tag of the answer.
var refused = map[byte]byte{
	0x66: 0x67, // modify
	0x68: 0x69, // add
	0x4a: 0x6b, // delete
	0x6c: 0x6d, // modify DN
	0x6e: 0x6f, // compare
}

const (
	tagControls      = 0xa0
	tagSimple        = 0x80 // the simple choice in a bind
	tagRequestName   = 0x80
	tagResponseName  = 0x8a
	tagResponseValue = 0x8b

	oidWhoAmI = "1.3.6.1.4.1.4203.1.11.3"
	oidNotice = "1.3.6.1.4.1.1466.20036"
	// oidManageDsaIT asks that referrals are shown as ordinary entries. There are
	// none, so it is followed whatever we do.
	oidManageDsaIT = "2.16.840.1.113730.3.4.2"
)

// Code is a result code (RFC 4511 appendix A).
type Code int

// The result codes the server and the directory use.
const (
	Success                      Code = 0
	ProtocolError                Code = 2
	SizeLimitExceeded            Code = 4
	AuthMethodNotSupported       Code = 7
	UnavailableCriticalExtension Code = 12
	NoSuchObject                 Code = 32
	InvalidCredentials           Code = 49
	InsufficientAccessRights     Code = 50
	Unavailable                  Code = 52
	UnwillingToPerform           Code = 53
)

// Scope is how much of the tree a search covers.
type Scope int

// The scopes.
const (
	BaseObject   Scope = 0
	SingleLevel  Scope = 1
	WholeSubtree Scope = 2
)

// SearchRequest is a search.
type SearchRequest struct {
	BaseDN string
	Scope  Scope
	// SizeLimit is the most entries the client wants, 0 for all.
	SizeLimit int
	// TypesOnly asks for the attributes' names without values.
	TypesOnly  bool
	Filter     Filter
	Attributes []string
}

// Entry is an entry in the answer to a search.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

type message struct {
	id   int
	op   byte
	body []byte
	// critical says that the client requires a control that is not supported.
	critical bool
}

func parseMessage(b []byte) (message, error) {
	p := &parser{b: b}
	m := message{id: p.integer(tagInteger)}
	m.op, m.body = p.next()
	if p.peek() == tagControls {
		list := &parser{b: p.expect(tagControls)}
		for !list.empty() {
			c := &parser{b: list.expect(tagSequence)}
			oid := c.str(tagOctetString)
			if c.peek() == tagBoolean && c.boolean() && oid != oidManageDsaIT {
				m.critical = true
			}
			if c.err != nil {
				list.fail()
			}
		}
		if list.err != nil {
			p.fail()
		}
	}
	return m, p.err
}

type bindRequest struct {
	version        int
	name, password string
	simple         bool
}

func parseBind(b []byte) (bindRequest, error) {
	p := &parser{b: b}
	r := bindRequest{version: p.integer(tagInteger), name: p.str(tagOctetString)}
	tag, secret := p.next()
	if tag == tagSimple {
		r.simple, r.password = true, string(secret)
	}
	return r, p.err
}

func parseSearch(b []byte) (*SearchRequest, error) {
	p := &parser{b: b}
	r := &SearchRequest{BaseDN: p.str(tagOctetString), Scope: Scope(p.integer(tagEnumerated))}
	p.integer(tagEnumerated) // aliases: there are none
	r.SizeLimit = p.integer(tagInteger)
	p.integer(tagInteger) // time limit: a search is a pass through memory
	r.TypesOnly = p.boolean()
	r.Filter = parseFilter(p, 0)
	attrs := &parser{b: p.expect(tagSequence)}
	for !attrs.empty() {
		r.Attributes = append(r.Attributes, attrs.str(tagOctetString))
	}
	if p.err != nil || attrs.err != nil || r.Scope > WholeSubtree {
		return nil, errMalformed
	}
	return r, nil
}

func encodeMessage(id int, op []byte) []byte {
	return tlv(tagSequence, number(tagInteger, id), op)
}

func encodeResult(op byte, code Code, text string, more ...[]byte) []byte {
	parts := append([][]byte{number(tagEnumerated, int(code)), octets(""), octets(text)}, more...)
	return tlv(op, parts...)
}

func encodeEntry(e Entry, typesOnly bool) []byte {
	names := make([]string, 0, len(e.Attrs))
	for n := range e.Attrs {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	var attrs [][]byte
	for _, n := range names {
		var values [][]byte
		if !typesOnly {
			for _, v := range e.Attrs[n] {
				values = append(values, octets(v))
			}
		}
		attrs = append(attrs, tlv(tagSequence, octets(n), tlv(tagSet, values...)))
	}
	return tlv(opSearchEntry, octets(e.DN), tlv(tagSequence, attrs...))
}
