// Package radius is a RADIUS server (RFC 2865) for WPA2/WPA3-Enterprise.
// It supports EAP-TTLS (RFC 5281) with PAP in the tunnel, so that the password can
// be checked against the directory with an ordinary LDAP bind. The access points get
// the keys for the Wi-Fi encryption in MS-MPPE attributes (RFC 2548).
package radius

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RADIUS requires MD5.
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// Paketkoder.
const (
	codeAccessRequest   = 1
	codeAccessAccept    = 2
	codeAccessReject    = 3
	codeAccessChallenge = 11
)

// Attributtyper.
const (
	attrUserName             = 1
	attrState                = 24
	attrVendorSpecific       = 26
	attrCallingStationID     = 31
	attrNASIdentifier        = 32
	attrEAPMessage           = 79
	attrMessageAuthenticator = 80
)

const (
	vendorMicrosoft = 311
	msMPPESendKey   = 16
	msMPPERecvKey   = 17
)

type attr struct {
	typ   byte
	value []byte
}

type packet struct {
	code  byte
	id    byte
	auth  [16]byte
	attrs []attr
}

func parsePacket(b []byte) (*packet, error) {
	if len(b) < 20 {
		return nil, errors.New("packet too short")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 20 || n > len(b) || n > 4096 {
		return nil, errors.New("invalid packet length")
	}
	p := &packet{code: b[0], id: b[1]}
	copy(p.auth[:], b[4:20])
	for rest := b[20:n]; len(rest) > 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return nil, errors.New("invalid attribute")
		}
		p.attrs = append(p.attrs, attr{rest[0], append([]byte(nil), rest[2:rest[1]]...)})
		rest = rest[rest[1]:]
	}
	return p, nil
}

func (p *packet) get(t byte) []byte {
	for _, a := range p.attrs {
		if a.typ == t {
			return a.value
		}
	}
	return nil
}

// joined joins all attributes of a type (EAP-Message is split into pieces).
func (p *packet) joined(t byte) []byte {
	var out []byte
	for _, a := range p.attrs {
		if a.typ == t {
			out = append(out, a.value...)
		}
	}
	return out
}

func (p *packet) add(t byte, v []byte) {
	for len(v) > 253 {
		p.attrs = append(p.attrs, attr{t, v[:253]})
		v = v[253:]
	}
	p.attrs = append(p.attrs, attr{t, v})
}

func (p *packet) marshal() []byte {
	b := make([]byte, 20, 512)
	b[0], b[1] = p.code, p.id
	copy(b[4:20], p.auth[:])
	for _, a := range p.attrs {
		b = append(b, a.typ, byte(len(a.value)+2))
		b = append(b, a.value...)
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// messageAuthenticatorOK checks Message-Authenticator (RFC 3579) in a
// request. The attribute is required; it also protects against BlastRADIUS.
func messageAuthenticatorOK(raw []byte, secret []byte) bool {
	n := int(binary.BigEndian.Uint16(raw[2:4]))
	b := append([]byte(nil), raw[:n]...)
	var got []byte
	for i := 20; i+2 <= n; i += int(b[i+1]) {
		if b[i+1] < 2 {
			return false
		}
		if b[i] == attrMessageAuthenticator && b[i+1] == 18 {
			got = append([]byte(nil), b[i+2:i+18]...)
			clear(b[i+2 : i+18])
		}
	}
	if got == nil {
		return false
	}
	m := hmac.New(md5.New, secret)
	m.Write(b)
	return hmac.Equal(m.Sum(nil), got)
}

// response builds a signed response to req.
func response(req *packet, code byte, attrs []attr, secret []byte) []byte {
	p := &packet{code: code, id: req.id, auth: req.auth}
	p.attrs = append(p.attrs, attrs...)
	p.attrs = append(p.attrs, attr{attrMessageAuthenticator, make([]byte, 16)})
	b := p.marshal()
	m := hmac.New(md5.New, secret)
	m.Write(b)
	copy(b[len(b)-16:], m.Sum(nil))
	h := md5.New() //nolint:gosec
	h.Write(b)
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	return b
}

// mppeKey encrypts a key according to RFC 2548 section 2.4.2 and puts it
// in a Microsoft attribute.
func mppeKey(vendorType byte, key, secret []byte, reqAuth [16]byte) attr {
	salt := make([]byte, 2)
	_, _ = rand.Read(salt)
	salt[0] |= 0x80
	plain := append([]byte{byte(len(key))}, key...)
	if r := len(plain) % 16; r != 0 {
		plain = append(plain, make([]byte, 16-r)...)
	}
	cipher := make([]byte, len(plain))
	prev := append(append([]byte(nil), reqAuth[:]...), salt...)
	for i := 0; i < len(plain); i += 16 {
		h := md5.New() //nolint:gosec
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := range 16 {
			cipher[i+j] = plain[i+j] ^ b[j]
		}
		prev = cipher[i : i+16]
	}
	v := make([]byte, 6, 8+len(cipher))
	binary.BigEndian.PutUint32(v[:4], vendorMicrosoft)
	v[4], v[5] = vendorType, byte(2+2+len(cipher))
	v = append(append(v, salt...), cipher...)
	return attr{attrVendorSpecific, v}
}

func randomState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return string(b)
}
