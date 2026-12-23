// Package dns is the company's DNS server: authoritative for the company's zones
// (with automatic PTR records for A records) and forwards other queries
// to upstream DNS.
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

// Config is the service's configuration.
type Config struct {
	// Listen is the address for both UDP and TCP, by default ":53".
	Listen string `json:"listen,omitempty"`
	Zones  []Zone `json:"zones"`
	// Forwarders are upstream DNS servers (host:port). An empty list means that
	// only the own zones are answered.
	Forwarders []string `json:"forwarders,omitempty"`
	// ForwardZones are sent to other servers instead of being answered here,
	// for example the AD zone to Samba AD (see ADR 0008).
	ForwardZones []ForwardZone `json:"forwardZones,omitempty"`
}

// ForwardZone is a zone forwarded to other servers.
type ForwardZone struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"` // host:port
}

// Zone is a zone the server is authoritative for.
type Zone struct {
	Name    string   `json:"name"` // for example "example.com"
	Records []Record `json:"records"`
}

// Record is a record. Name is relative to the zone ("@" for the zone apex) or
// fully qualified with a trailing dot. Value is written as in a zone file, for example
// "10.20.0.2", "10 mail.example.com." or "0 5 389 ldap.example.com.".
type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
}

// Service is the DNS service.
var Service = svc.Service{
	Name:        "dns",
	Description: "DNS for the company's domain and forwarding to the internet",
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

// Server answers DNS queries.
type Server struct {
	zones      map[string]*zone // key: canonical zone name with dot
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

// New builds a server from the configuration.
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
			return nil, fmt.Errorf("invalid forwarded zone %q", fz.Name)
		}
		s.fwdZones[name] = fz.Servers
	}
	for _, zc := range cfg.Zones {
		origin := mdns.CanonicalName(zc.Name)
		if _, ok := mdns.IsDomainName(origin); !ok {
			return nil, fmt.Errorf("invalid zone name %q", zc.Name)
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
				return nil, fmt.Errorf("zone %s: %s is outside the zone", zc.Name, name)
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
				return nil, fmt.Errorf("zone %s: %s has a CNAME and other records", zc.Name, name)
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
		return nil, fmt.Errorf("unknown record type %q", r.Type)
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
		return nil, fmt.Errorf("record %s %s has no value", r.Name, typ)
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

// ListenAndServe listens on UDP and TCP until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	return Serve(ctx, addr, func() *Server { return s })
}

// Serve is ListenAndServe with a server that is asked for at each query, for a
// configuration that changes.
func Serve(ctx context.Context, addr string, server func() *Server) error {
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) { server().ServeDNS(w, req) })
	servers := []*mdns.Server{
		{Addr: addr, Net: "udp", Handler: h},
		{Addr: addr, Net: "tcp", Handler: h},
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

// Answer answers a query.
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

// findForwardZone returns the servers for the forwarded zone the name
// is in, or nil.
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
	// Follow CNAME within the zone.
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
		lastErr = errors.New("no upstream answers")
	}
	return nil, lastErr
}
