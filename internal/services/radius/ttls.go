package radius

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// EAP codes and types.
const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapTypeIdentity = 1
	eapTypeNak      = 3
	eapTypeTTLS     = 21
)

// TTLS-flaggor.
const (
	ttlsLength = 0x80
	ttlsMore   = 0x40
	ttlsStart  = 0x20
)

// fragmentSize is the largest amount of TLS data per EAP request.
const fragmentSize = 1000

// maxTLSMessage limits how much data a client may send in fragments.
const maxTLSMessage = 64 << 10

type eapPacket struct {
	code, id, typ byte
	data          []byte
}

func parseEAP(b []byte) (*eapPacket, error) {
	if len(b) < 4 {
		return nil, errors.New("EAP packet too short")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 4 || n > len(b) {
		return nil, errors.New("invalid EAP length")
	}
	p := &eapPacket{code: b[0], id: b[1]}
	if n > 4 {
		p.typ = b[4]
		p.data = b[5:n]
	}
	return p, nil
}

func (p *eapPacket) marshal() []byte {
	n := 4
	if p.code == eapRequest || p.code == eapResponse {
		n += 1 + len(p.data)
	}
	b := make([]byte, 4, n)
	b[0], b[1] = p.code, p.id
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	if n > 4 {
		b = append(b, p.typ)
		b = append(b, p.data...)
	}
	return b
}

// result is the result of the sign-in in the tunnel.
type result struct {
	user string
	msk  []byte
	err  error
}

// tlsEngine runs a TLS server over EAP. The TLS engine runs in its own goroutine;
// step sends in the client's data and returns what the server wants to send.
// When idle the goroutine always waits for data in in.
type tlsEngine struct {
	in   chan []byte
	need chan struct{}
	done chan result
	quit chan struct{}

	mu   sync.Mutex
	out  bytes.Buffer
	rbuf []byte

	closeOnce sync.Once
	finished  *result
}

func newTLSEngine(cfg *tls.Config, inner func(*tls.Conn) result) *tlsEngine {
	e := &tlsEngine{in: make(chan []byte), need: make(chan struct{}), done: make(chan result, 1), quit: make(chan struct{})}
	go func() {
		c := tls.Server(e, cfg)
		if err := c.Handshake(); err != nil {
			e.done <- result{err: err}
			return
		}
		e.done <- inner(c)
	}()
	// The handshake starts by waiting for the client's ClientHello.
	select {
	case <-e.need:
	case r := <-e.done:
		e.finished = &r
	}
	return e
}

// step gives the TLS engine data and waits until it wants more or is done.
func (e *tlsEngine) step(data []byte, timeout time.Duration) ([]byte, *result) {
	if e.finished != nil {
		return nil, e.finished
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case e.in <- data:
	case <-t.C:
		e.finished = &result{err: errors.New("the TLS engine does not answer")}
		return nil, e.finished
	}
	select {
	case <-e.need:
	case r := <-e.done:
		e.finished = &r
	case <-t.C:
		e.finished = &result{err: errors.New("timeout in the tunnel")}
	}
	return e.takeOut(), e.finished
}

func (e *tlsEngine) takeOut() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := append([]byte(nil), e.out.Bytes()...)
	e.out.Reset()
	return b
}

// close avslutar TLS-motorns goroutine.
func (e *tlsEngine) close() {
	e.closeOnce.Do(func() { close(e.quit) })
}

// Read implements net.Conn for the TLS engine.
func (e *tlsEngine) Read(p []byte) (int, error) {
	if len(e.rbuf) == 0 {
		select {
		case e.need <- struct{}{}:
		case <-e.quit:
			return 0, io.EOF
		}
		select {
		case e.rbuf = <-e.in:
		case <-e.quit:
			return 0, io.EOF
		}
		if len(e.rbuf) == 0 {
			return 0, io.ErrUnexpectedEOF
		}
	}
	n := copy(p, e.rbuf)
	e.rbuf = e.rbuf[n:]
	return n, nil
}

// Write implements net.Conn for the TLS engine.
func (e *tlsEngine) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.out.Write(p)
}

func (e *tlsEngine) Close() error                     { return nil }
func (e *tlsEngine) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (e *tlsEngine) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (e *tlsEngine) SetDeadline(time.Time) error      { return nil }
func (e *tlsEngine) SetReadDeadline(time.Time) error  { return nil }
func (e *tlsEngine) SetWriteDeadline(time.Time) error { return nil }

// Diameter AVPs in the TTLS tunnel (RFC 5281 section 10).
const (
	avpUserName     = 1
	avpUserPassword = 2
	avpFlagVendor   = 0x80
)

// parseAVPs reads User-Name and User-Password. ok is false if the data is
// incomplete.
func parseAVPs(b []byte) (user, password string, ok bool, err error) {
	for len(b) > 0 {
		if len(b) < 8 {
			return "", "", false, nil
		}
		code := binary.BigEndian.Uint32(b[:4])
		flags := b[4]
		n := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		hdr := 8
		if flags&avpFlagVendor != 0 {
			hdr = 12
		}
		if n < hdr {
			return "", "", false, errors.New("invalid AVP")
		}
		padded := (n + 3) &^ 3
		if len(b) < n {
			return "", "", false, nil
		}
		v := b[hdr:n]
		if flags&avpFlagVendor == 0 {
			switch code {
			case avpUserName:
				user = string(v)
			case avpUserPassword:
				password = string(bytes.TrimRight(v, "\x00"))
			}
		}
		if len(b) < padded {
			b = nil
		} else {
			b = b[padded:]
		}
	}
	return user, password, true, nil
}
