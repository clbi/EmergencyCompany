package ldapserver

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
)

// The BER types LDAP uses (RFC 4511 section 5.1): tags are always one octet and
// lengths always definite.
const (
	tagBoolean     = 0x01
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagEnumerated  = 0x0a
	tagSequence    = 0x30
	tagSet         = 0x31
)

var errMalformed = errors.New("malformed message")

// parser reads the elements in b one after the other. After the first error
// everything it returns is empty, so the caller only has to look at err once.
type parser struct {
	b   []byte
	err error
}

func (p *parser) fail() {
	p.b = nil
	if p.err == nil {
		p.err = errMalformed
	}
}

func (p *parser) empty() bool { return len(p.b) == 0 }

// peek returns the next element's tag, or 0 when there are no more.
func (p *parser) peek() byte {
	if len(p.b) == 0 {
		return 0
	}
	return p.b[0]
}

// next returns the next element's tag and content. The content is a part of the
// message, not a copy.
func (p *parser) next() (byte, []byte) {
	if len(p.b) < 2 || p.b[0]&0x1f == 0x1f {
		p.fail()
		return 0, nil
	}
	tag, first, rest := p.b[0], p.b[1], p.b[2:]
	n := uint64(first)
	if first >= 0x80 {
		// Windows always writes the length in four octets, also when it is short.
		octets := int(first & 0x7f)
		if octets == 0 || octets > 4 || octets > len(rest) {
			p.fail()
			return 0, nil
		}
		n = 0
		for _, o := range rest[:octets] {
			n = n<<8 | uint64(o)
		}
		rest = rest[octets:]
	}
	if n > uint64(len(rest)) {
		p.fail()
		return 0, nil
	}
	p.b = rest[n:]
	return tag, rest[:n]
}

// expect returns the content of the next element, which must have the tag.
func (p *parser) expect(tag byte) []byte {
	if p.peek() != tag {
		p.fail()
		return nil
	}
	_, body := p.next()
	return body
}

func (p *parser) str(tag byte) string { return string(p.expect(tag)) }

// integer reads an INTEGER or ENUMERATED between 0 and 2^31-1, which is the range
// of every number in an LDAP request.
func (p *parser) integer(tag byte) int {
	body := p.expect(tag)
	if len(body) == 0 || len(body) > 8 || body[0] >= 0x80 {
		p.fail()
		return 0
	}
	var n uint64
	for _, o := range body {
		n = n<<8 | uint64(o)
	}
	if n > math.MaxInt32 {
		p.fail()
		return 0
	}
	return int(n)
}

func (p *parser) boolean() bool {
	body := p.expect(tagBoolean)
	if len(body) != 1 {
		p.fail()
		return false
	}
	return body[0] != 0
}

// readMessage reads one message and returns what is inside its SEQUENCE. Nothing
// is allocated for a message that is longer than limit.
func readMessage(r *bufio.Reader, limit int) ([]byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if tag != tagSequence {
		return nil, errMalformed
	}
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n := uint64(first)
	if first >= 0x80 {
		octets := int(first & 0x7f)
		if octets == 0 || octets > 4 {
			return nil, errMalformed
		}
		n = 0
		for range octets {
			o, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			n = n<<8 | uint64(o)
		}
	}
	if n > uint64(limit) {
		return nil, fmt.Errorf("%w: %d bytes, at most %d are accepted", errMalformed, n, limit)
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

// tlv writes an element with the parts as its content.
func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n+6)
	out = append(out, tag)
	if n < 0x80 {
		out = append(out, byte(n))
	} else {
		var octets []byte
		for x := n; x > 0; x >>= 8 {
			octets = append([]byte{byte(x)}, octets...)
		}
		out = append(out, 0x80|byte(len(octets)))
		out = append(out, octets...)
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func octets(s string) []byte { return tlv(tagOctetString, []byte(s)) }

// number writes a number that is not negative.
func number(tag byte, n int) []byte {
	b := []byte{byte(n)}
	for n >>= 8; n > 0; n >>= 8 {
		b = append([]byte{byte(n)}, b...)
	}
	if b[0] >= 0x80 {
		b = append([]byte{0}, b...)
	}
	return tlv(tag, b)
}
