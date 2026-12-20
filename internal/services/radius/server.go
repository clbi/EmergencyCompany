package radius

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/services/idp"
)

// Authenticator kontrollerar lösenord, t.ex. idp.LDAPDirectory.
type Authenticator interface {
	Authenticate(uid, password string) (idp.Identity, error)
}

// Client är en accesspunkt eller switch som får fråga servern.
type Client struct {
	Name string `json:"name"`
	// Address är en IP-adress eller ett nät i CIDR-form.
	Address string `json:"address"`
	Secret  string `json:"secret"`
}

const (
	sessionTTL     = 60 * time.Second
	maxSessions    = 2000
	stepTimeout    = 15 * time.Second
	duplicateTTL   = 30 * time.Second
	maxInnerBuffer = 8 << 10
)

type clientEntry struct {
	name   string
	prefix netip.Prefix
	secret []byte
}

// Server hanterar RADIUS-paket.
type Server struct {
	clients []clientEntry
	tls     *tls.Config
	auth    Authenticator
	groups  []string
	log     *slog.Logger
	now     func() time.Time

	mu       sync.Mutex
	sessions map[string]*session
	recent   map[string]*cached
}

type cached struct {
	resp    []byte // nil medan begäran behandlas
	expires time.Time
}

type session struct {
	mu       sync.Mutex
	client   string
	engine   *tlsEngine
	eapID    byte
	inBuf    []byte
	out      []byte
	outSent  int
	lastSeen time.Time
	outer    string
}

// NewServer skapar servern. groups begränsar, om angivet, vilka grupper
// som får logga in.
func NewServer(clients []Client, cert tls.Certificate, auth Authenticator, groups []string, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{auth: auth, groups: groups, log: log, now: time.Now,
		sessions: map[string]*session{}, recent: map[string]*cached{}}
	for _, c := range clients {
		var p netip.Prefix
		if a, err := netip.ParseAddr(c.Address); err == nil {
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		} else if p, err = netip.ParsePrefix(c.Address); err != nil {
			return nil, fmt.Errorf("klienten %s: ogiltig adress %q", c.Name, c.Address)
		}
		if len(c.Secret) < 16 {
			return nil, fmt.Errorf("klienten %s: hemligheten måste vara minst 16 tecken", c.Name)
		}
		s.clients = append(s.clients, clientEntry{c.Name, p.Masked(), []byte(c.Secret)})
	}
	s.tls = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// EAP-TTLS med TLS 1.3 (RFC 9427) stöds inte av alla klienter än.
		MaxVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
	}
	return s, nil
}

func (s *Server) client(addr netip.Addr) *clientEntry {
	addr = addr.Unmap()
	for i := range s.clients {
		if s.clients[i].prefix.Contains(addr) {
			return &s.clients[i]
		}
	}
	return nil
}

// Serve tar emot paket tills pc stängs.
func (s *Server) Serve(pc net.PacketConn) error {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	go func() {
		for range t.C {
			s.prune()
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		raw := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.Handle(raw, addr); resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
	}
}

func (s *Server) prune() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, c := range s.recent {
		if now.After(c.expires) {
			delete(s.recent, k)
		}
	}
	for k, ss := range s.sessions {
		if now.Sub(ss.lastSeen) > sessionTTL {
			ss.engine.close()
			delete(s.sessions, k)
		}
	}
}

// Handle behandlar ett paket och returnerar svaret, eller nil om paketet
// ska ignoreras.
func (s *Server) Handle(raw []byte, from net.Addr) []byte {
	ap, err := netip.ParseAddrPort(from.String())
	if err != nil {
		return nil
	}
	cl := s.client(ap.Addr())
	if cl == nil {
		s.log.Warn("paket från okänd klient ignoreras", "från", ap.Addr().String())
		return nil
	}
	req, err := parsePacket(raw)
	if err != nil || req.code != codeAccessRequest {
		return nil
	}
	if !messageAuthenticatorOK(raw, cl.secret) {
		s.log.Warn("paket med fel eller saknad Message-Authenticator ignoreras (fel hemlighet?)", "klient", cl.name)
		return nil
	}
	key := ap.String() + string(req.id) + string(req.auth[:])
	s.mu.Lock()
	if c, ok := s.recent[key]; ok {
		s.mu.Unlock()
		return c.resp // omsändning: samma svar igen, eller inget om det pågår
	}
	s.recent[key] = &cached{expires: s.now().Add(duplicateTTL)}
	s.mu.Unlock()

	resp := s.handleAccess(req, cl)
	s.mu.Lock()
	s.recent[key].resp = resp
	s.mu.Unlock()
	return resp
}

func (s *Server) reject(req *packet, cl *clientEntry, eapID byte, why string, args ...any) []byte {
	s.log.Info("inloggning nekad", append([]any{"orsak", why, "klient", cl.name, "enhet", string(req.get(attrCallingStationID))}, args...)...)
	return response(req, codeAccessReject, []attr{{attrEAPMessage, (&eapPacket{code: eapFailure, id: eapID}).marshal()}}, cl.secret)
}

func (s *Server) challenge(req *packet, cl *clientEntry, state string, e *eapPacket) []byte {
	p := &packet{}
	p.add(attrEAPMessage, e.marshal())
	p.attrs = append(p.attrs, attr{attrState, []byte(state)})
	return response(req, codeAccessChallenge, p.attrs, cl.secret)
}

func (s *Server) handleAccess(req *packet, cl *clientEntry) []byte {
	raw := req.joined(attrEAPMessage)
	if raw == nil {
		return s.reject(req, cl, 0, "bara EAP stöds")
	}
	e, err := parseEAP(raw)
	if err != nil || e.code != eapResponse {
		return s.reject(req, cl, 0, "ogiltigt EAP-paket")
	}
	state := string(req.get(attrState))
	if state == "" {
		if e.typ != eapTypeIdentity {
			return s.reject(req, cl, e.id, "EAP utan identitet")
		}
		return s.start(req, cl, e)
	}
	s.mu.Lock()
	ss := s.sessions[state]
	s.mu.Unlock()
	if ss == nil || ss.client != cl.name {
		return s.reject(req, cl, e.id, "okänd eller utgången session")
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.lastSeen = s.now()
	if e.id != ss.eapID {
		return s.reject(req, cl, e.id, "fel EAP-id")
	}
	if e.typ == eapTypeNak {
		s.endSession(state)
		return s.reject(req, cl, e.id, "enheten stöder inte EAP-TTLS; välj TTLS med PAP i Wi-Fi-inställningarna", "användare", ss.outer)
	}
	if e.typ != eapTypeTTLS || len(e.data) < 1 {
		s.endSession(state)
		return s.reject(req, cl, e.id, "oväntad EAP-typ")
	}
	flags, data := e.data[0], e.data[1:]
	if flags&ttlsLength != 0 {
		if len(data) < 4 {
			s.endSession(state)
			return s.reject(req, cl, e.id, "ogiltigt TTLS-paket")
		}
		data = data[4:]
	}
	if flags&ttlsMore != 0 {
		ss.inBuf = append(ss.inBuf, data...)
		if len(ss.inBuf) > maxTLSMessage {
			s.endSession(state)
			return s.reject(req, cl, e.id, "för stort TLS-meddelande")
		}
		return s.next(req, cl, state, ss)
	}
	full := append(ss.inBuf, data...)
	ss.inBuf = nil
	if len(full) == 0 {
		// Kvittens på ett fragment från oss.
		if ss.outSent < len(ss.out) {
			return s.next(req, cl, state, ss)
		}
		if ss.engine.finished != nil {
			return s.finish(req, cl, state, ss, e.id)
		}
		s.endSession(state)
		return s.reject(req, cl, e.id, "tomt TTLS-svar mitt i handskakningen")
	}
	out, res := ss.engine.step(full, stepTimeout)
	if res != nil && res.err != nil {
		s.endSession(state)
		return s.reject(req, cl, e.id, "inloggningen misslyckades", "användare", res.user, "fel", res.err)
	}
	if len(out) > 0 {
		ss.out, ss.outSent = out, 0
		return s.next(req, cl, state, ss)
	}
	if res != nil {
		return s.finish(req, cl, state, ss, e.id)
	}
	return s.next(req, cl, state, ss)
}

func (s *Server) start(req *packet, cl *clientEntry, e *eapPacket) []byte {
	ss := &session{client: cl.name, engine: newTLSEngine(s.tls, s.inner), eapID: e.id + 1, lastSeen: s.now(), outer: string(e.data)}
	state := randomState()
	s.mu.Lock()
	if len(s.sessions) >= maxSessions {
		s.mu.Unlock()
		ss.engine.close()
		return s.reject(req, cl, e.id, "för många pågående inloggningar")
	}
	s.sessions[state] = ss
	s.mu.Unlock()
	return s.challenge(req, cl, state, &eapPacket{code: eapRequest, id: ss.eapID, typ: eapTypeTTLS, data: []byte{ttlsStart}})
}

// next skickar nästa fragment av ss.out, eller en tom kvittens.
func (s *Server) next(req *packet, cl *clientEntry, state string, ss *session) []byte {
	ss.eapID++
	rest := ss.out[ss.outSent:]
	var data []byte
	if len(rest) == 0 {
		data = []byte{0}
	} else {
		chunk := min(len(rest), fragmentSize)
		flags := byte(0)
		if ss.outSent == 0 && len(rest) > fragmentSize {
			flags |= ttlsLength
		}
		if chunk < len(rest) {
			flags |= ttlsMore
		}
		data = []byte{flags}
		if flags&ttlsLength != 0 {
			data = binary.BigEndian.AppendUint32(data, uint32(len(ss.out)))
		}
		data = append(data, rest[:chunk]...)
		ss.outSent += chunk
	}
	return s.challenge(req, cl, state, &eapPacket{code: eapRequest, id: ss.eapID, typ: eapTypeTTLS, data: data})
}

func (s *Server) finish(req *packet, cl *clientEntry, state string, ss *session, eapID byte) []byte {
	s.endSession(state)
	r := ss.engine.finished
	if r.err != nil {
		return s.reject(req, cl, eapID, "inloggningen misslyckades", "användare", r.user, "fel", r.err)
	}
	attrs := []attr{
		{attrEAPMessage, (&eapPacket{code: eapSuccess, id: eapID}).marshal()},
		{attrUserName, []byte(r.user)},
		mppeKey(msMPPERecvKey, r.msk[:32], cl.secret, req.auth),
		mppeKey(msMPPESendKey, r.msk[32:64], cl.secret, req.auth),
	}
	s.log.Info("inloggning godkänd", "användare", r.user, "klient", cl.name, "enhet", string(req.get(attrCallingStationID)))
	return response(req, codeAccessAccept, attrs, cl.secret)
}

func (s *Server) endSession(state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sessions[state]; ok {
		ss.engine.close()
		delete(s.sessions, state)
	}
}

// inner kör fas 2 i tunneln: läser User-Name och User-Password och
// kontrollerar dem mot katalogen.
func (s *Server) inner(c *tls.Conn) result {
	var buf []byte
	tmp := make([]byte, 4096)
	var user, password string
	for {
		n, err := c.Read(tmp)
		if err != nil {
			return result{err: fmt.Errorf("läs fas 2: %w", err)}
		}
		buf = append(buf, tmp[:n]...)
		u, p, ok, err := parseAVPs(buf)
		if err != nil {
			return result{err: err}
		}
		if ok {
			user, password = u, p
			break
		}
		if len(buf) > maxInnerBuffer {
			return result{err: errors.New("för stort fas 2-meddelande")}
		}
	}
	if user == "" || password == "" {
		return result{user: user, err: errors.New("användarnamn eller lösenord saknas i tunneln (använd PAP)")}
	}
	id, err := s.auth.Authenticate(user, password)
	if err != nil {
		return result{user: user, err: err}
	}
	if len(s.groups) > 0 && !slices.ContainsFunc(id.Groups, func(g string) bool { return slices.Contains(s.groups, g) }) {
		return result{user: id.UID, err: fmt.Errorf("inte medlem i någon av grupperna %v", s.groups)}
	}
	st := c.ConnectionState()
	msk, err := st.ExportKeyingMaterial("ttls keying material", nil, 64)
	if err != nil {
		return result{user: id.UID, err: fmt.Errorf("nyckelmaterial: %w", err)}
	}
	return result{user: id.UID, msk: msk}
}
