// Package dns är företagets DNS-server: auktoritativ för företagets zoner
// (med automatiska PTR-poster för A-poster) och vidarebefordrar övriga frågor
// till uppströms DNS.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration.
type Config struct {
	// Listen är adressen för både UDP och TCP, standard ":53".
	Listen string `json:"listen,omitempty"`
	Zones  []Zone `json:"zones"`
	// Forwarders är uppströms DNS-servrar (host:port). Tom lista betyder att
	// bara de egna zonerna besvaras.
	Forwarders []string `json:"forwarders,omitempty"`
	// ForwardZones skickas till egna servrar i stället för att besvaras här,
	// till exempel AD-zonen till Samba AD (se ADR 0008).
	ForwardZones []ForwardZone `json:"forwardZones,omitempty"`
}

// ForwardZone är en zon som vidarebefordras till andra servrar.
type ForwardZone struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"` // host:port
}

// Zone är en zon som servern är auktoritativ för.
type Zone struct {
	Name    string   `json:"name"` // till exempel "exempel.se"
	Records []Record `json:"records"`
}

// Record är en post. Name är relativt zonen ("@" för zonens topp) eller
// fullständigt med avslutande punkt. Value skrivs som i en zonfil, till exempel
// "10.20.0.2", "10 mail.exempel.se." eller "0 5 389 ldap.exempel.se.".
type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
}

// Service är DNS-tjänsten.
var Service = svc.Service{
	Name:        "dns",
	Description: "DNS för företagets domän och vidarebefordran till internet",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		srv, err := New(cfg)
		if err != nil {
			return err
		}
		if cfg.Listen == "" {
			cfg.Listen = ":53"
		}
		env.Log.Info("listening", "address", cfg.Listen, "zones", len(cfg.Zones), "upstream", cfg.Forwarders)
		return srv.ListenAndServe(ctx, cfg.Listen)
	},
}

// Server besvarar DNS-frågor.
type Server struct {
	zones      map[string]*zone // nyckel: kanoniskt zonnamn med punkt
	ptr        map[string][]mdns.RR
	forwarders []string
	fwdZones   map[string][]string // kanoniskt zonnamn -> servrar
	client     *mdns.Client
}

type zone struct {
	name  string
	soa   *mdns.SOA
	ns    []mdns.RR
	names map[string][]mdns.RR // kanoniskt namn -> poster
}

// New bygger en server från konfigurationen.
func New(cfg Config) (*Server, error) {
	s := &Server{
		zones:      map[string]*zone{},
		ptr:        map[string][]mdns.RR{},
		forwarders: cfg.Forwarders,
		fwdZones:   map[string][]string{},
		client:     &mdns.Client{Timeout: 3 * time.Second},
	}
	for _, fz := range cfg.ForwardZones {
		name := mdns.CanonicalName(fz.Name)
		if _, ok := mdns.IsDomainName(name); !ok || len(fz.Servers) == 0 {
			return nil, fmt.Errorf("ogiltig vidarebefordrad zon %q", fz.Name)
		}
		s.fwdZones[name] = fz.Servers
	}
	for _, zc := range cfg.Zones {
		origin := mdns.CanonicalName(zc.Name)
		if _, ok := mdns.IsDomainName(origin); !ok {
			return nil, fmt.Errorf("ogiltigt zonnamn %q", zc.Name)
		}
		z := &zone{name: origin, names: map[string][]mdns.RR{}}
		z.soa = &mdns.SOA{
			Hdr:     mdns.RR_Header{Name: origin, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 300},
			Ns:      "ns." + origin,
			Mbox:    "hostmaster." + origin,
			Serial:  uint32(time.Now().Unix()),
			Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
		}
		for _, r := range zc.Records {
			rr, err := r.parse(origin)
			if err != nil {
				return nil, fmt.Errorf("zon %s: %w", zc.Name, err)
			}
			name := rr.Header().Name
			if !mdns.IsSubDomain(origin, name) {
				return nil, fmt.Errorf("zon %s: %s ligger utanför zonen", zc.Name, name)
			}
			if rr.Header().Rrtype == mdns.TypeNS && name == origin {
				z.ns = append(z.ns, rr)
			}
			z.names[name] = append(z.names[name], rr)
			if a, ok := rr.(*mdns.A); ok {
				rev, _ := mdns.ReverseAddr(a.A.String())
				s.ptr[rev] = append(s.ptr[rev], &mdns.PTR{
					Hdr: mdns.RR_Header{Name: rev, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: a.Hdr.Ttl},
					Ptr: name,
				})
			}
		}
		for name, rrs := range z.names {
			if hasType(rrs, mdns.TypeCNAME) && len(rrs) > 1 {
				return nil, fmt.Errorf("zon %s: %s har en CNAME och andra poster", zc.Name, name)
			}
		}
		s.zones[origin] = z
	}
	return s, nil
}

func (r Record) parse(origin string) (mdns.RR, error) {
	name := strings.TrimSpace(r.Name)
	switch {
	case name == "" || name == "@":
		name = origin
	case !strings.HasSuffix(name, "."):
		name = name + "." + origin
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = 300
	}
	typ := strings.ToUpper(strings.TrimSpace(r.Type))
	if _, ok := mdns.StringToType[typ]; !ok {
		return nil, fmt.Errorf("okänd posttyp %q", r.Type)
	}
	value := r.Value
	if typ == "TXT" && !strings.HasPrefix(value, `"`) {
		value = `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
	}
	rr, err := mdns.NewRR(fmt.Sprintf("$ORIGIN %s\n%s %d IN %s %s", origin, name, ttl, typ, value))
	if err != nil {
		return nil, fmt.Errorf("post %s %s %q: %w", r.Name, typ, r.Value, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("post %s %s saknar värde", r.Name, typ)
	}
	rr.Header().Name = mdns.CanonicalName(rr.Header().Name)
	return rr, nil
}

func hasType(rrs []mdns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

// ListenAndServe lyssnar på UDP och TCP tills ctx avbryts.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	servers := []*mdns.Server{
		{Addr: addr, Net: "udp", Handler: s},
		{Addr: addr, Net: "tcp", Handler: s},
	}
	errc := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errc <- srv.ListenAndServe()
		}()
	}
	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errc:
	}
	for _, srv := range servers {
		_ = srv.Shutdown()
	}
	wg.Wait()
	return err
}

// ServeDNS implementerar dns.Handler.
func (s *Server) ServeDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	resp := s.Answer(context.Background(), req)
	if resp == nil {
		return
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := 512
		if o := req.IsEdns0(); o != nil {
			size = int(o.UDPSize())
		}
		resp.Truncate(size)
	}
	_ = w.WriteMsg(resp)
}

// Answer besvarar en fråga.
func (s *Server) Answer(ctx context.Context, req *mdns.Msg) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	if len(req.Question) != 1 || req.Opcode != mdns.OpcodeQuery {
		resp.Rcode = mdns.RcodeNotImplemented
		return resp
	}
	q := req.Question[0]
	q.Name = mdns.CanonicalName(q.Name)

	if rrs, ok := s.ptr[q.Name]; ok && (q.Qtype == mdns.TypePTR || q.Qtype == mdns.TypeANY) {
		resp.Authoritative = true
		resp.Answer = rrs
		return resp
	}
	if servers := s.findForwardZone(q.Name); servers != nil {
		out, err := s.forward(ctx, req, servers)
		if err != nil {
			resp.Rcode = mdns.RcodeServerFailure
			return resp
		}
		out.Id = req.Id
		return out
	}
	if z := s.findZone(q.Name); z != nil {
		s.authoritative(z, q, resp)
		return resp
	}
	if len(s.forwarders) == 0 {
		resp.Rcode = mdns.RcodeRefused
		return resp
	}
	out, err := s.forward(ctx, req, s.forwarders)
	if err != nil {
		resp.Rcode = mdns.RcodeServerFailure
		return resp
	}
	out.Id = req.Id
	return out
}

// findForwardZone ger servrarna för den vidarebefordrade zon som namnet
// ligger i, eller nil.
func (s *Server) findForwardZone(name string) []string {
	if len(s.fwdZones) == 0 {
		return nil
	}
	for labels := name; ; {
		if servers, ok := s.fwdZones[labels]; ok {
			return servers
		}
		i, end := mdns.NextLabel(labels, 0)
		if end {
			return nil
		}
		labels = labels[i:]
	}
}

func (s *Server) findZone(name string) *zone {
	for labels := name; ; {
		if z, ok := s.zones[labels]; ok {
			return z
		}
		i, end := mdns.NextLabel(labels, 0)
		if end {
			return nil
		}
		labels = labels[i:]
	}
}

func (s *Server) authoritative(z *zone, q mdns.Question, resp *mdns.Msg) {
	resp.Authoritative = true
	name := q.Name
	// Följ CNAME inom zonen.
	for range 8 {
		rrs, ok := z.names[name]
		if !ok {
			if name == q.Name {
				if name == z.name && (q.Qtype == mdns.TypeSOA || q.Qtype == mdns.TypeANY) {
					resp.Answer = append(resp.Answer, z.soa)
					return
				}
				if name != z.name {
					resp.Rcode = mdns.RcodeNameError
				}
			}
			resp.Ns = []mdns.RR{z.soa}
			return
		}
		var cname *mdns.CNAME
		for _, rr := range rrs {
			if c, ok := rr.(*mdns.CNAME); ok && q.Qtype != mdns.TypeCNAME {
				cname = c
			}
			if rr.Header().Rrtype == q.Qtype || q.Qtype == mdns.TypeANY {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		if q.Qtype == mdns.TypeSOA && name == z.name {
			resp.Answer = append(resp.Answer, z.soa)
		}
		if cname == nil {
			if len(resp.Answer) == 0 {
				resp.Ns = []mdns.RR{z.soa} // NODATA
			}
			return
		}
		resp.Answer = append(resp.Answer, cname)
		if !mdns.IsSubDomain(z.name, cname.Target) {
			return
		}
		name = cname.Target
	}
}

func (s *Server) forward(ctx context.Context, req *mdns.Msg, upstream []string) (*mdns.Msg, error) {
	var lastErr error
	for _, up := range upstream {
		out, _, err := s.client.ExchangeContext(ctx, req, up)
		if err == nil && out != nil && out.Truncated {
			tcp := &mdns.Client{Net: "tcp", Timeout: s.client.Timeout}
			out, _, err = tcp.ExchangeContext(ctx, req, up)
		}
		if err == nil && out != nil {
			return out, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("inga uppströms svar")
	}
	return nil, lastErr
}
