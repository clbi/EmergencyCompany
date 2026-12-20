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

// EAP-koder och typer.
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

// fragmentSize är största mängd TLS-data per EAP-begäran.
const fragmentSize = 1000

// maxTLSMessage begränsar hur mycket data en klient får skicka i fragment.
const maxTLSMessage = 64 << 10

type eapPacket struct {
	code, id, typ byte
	data          []byte
}

func parseEAP(b []byte) (*eapPacket, error) {
	if len(b) < 4 {
		return nil, errors.New("för kort EAP-paket")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n < 4 || n > len(b) {
		return nil, errors.New("ogiltig EAP-längd")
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

// result är resultatet av inloggningen i tunneln.
type result struct {
	user string
	msk  []byte
	err  error
}

// tlsEngine kör en TLS-server över EAP. TLS-motorn körs i en egen goroutine;
// step skickar in klientens data och returnerar det servern vill skicka.
// I vila väntar goroutinen alltid på data i in.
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
	// Handskakningen börjar med att vänta på klientens ClientHello.
	select {
	case <-e.need:
	case r := <-e.done:
		e.finished = &r
	}
	return e
}

// step ger TLS-motorn data och väntar tills den vill ha mer eller är klar.
func (e *tlsEngine) step(data []byte, timeout time.Duration) ([]byte, *result) {
	if e.finished != nil {
		return nil, e.finished
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case e.in <- data:
	case <-t.C:
		e.finished = &result{err: errors.New("TLS-motorn svarar inte")}
		return nil, e.finished
	}
	select {
	case <-e.need:
	case r := <-e.done:
		e.finished = &r
	case <-t.C:
		e.finished = &result{err: errors.New("tidsgräns i tunneln")}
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

// Read implementerar net.Conn för TLS-motorn.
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

// Write implementerar net.Conn för TLS-motorn.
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

// Diameter-AVP:er i TTLS-tunneln (RFC 5281 avsnitt 10).
const (
	avpUserName     = 1
	avpUserPassword = 2
	avpFlagVendor   = 0x80
)

// parseAVPs läser User-Name och User-Password. ok är falskt om data är
// ofullständig.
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
			return "", "", false, errors.New("ogiltig AVP")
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
