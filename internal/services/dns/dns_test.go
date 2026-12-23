package dns

import (
	"context"
	"net"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func testConfig() Config {
	return Config{Zones: []Zone{{
		Name: "exempel.se",
		Records: []Record{
			{Name: "@", Type: "NS", Value: "ns"},
			{Name: "ns", Type: "A", Value: "10.20.0.2"},
			{Name: "dirigent", Type: "A", Value: "10.20.0.2"},
			{Name: "vard1", Type: "A", Value: "10.20.0.5"},
			{Name: "ldap", Type: "CNAME", Value: "vard1"},
			{Name: "@", Type: "MX", Value: "10 mail.exempel.se."},
			{Name: "_ldap._tcp", Type: "SRV", Value: "0 5 389 ldap.exempel.se."},
			{Name: "@", Type: "TXT", Value: "v=spf1 -all"},
		},
	}}}
}

func ask(t *testing.T, s *Server, name string, qtype uint16) *mdns.Msg {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	return s.Answer(context.Background(), m)
}

func TestAuthoritative(t *testing.T) {
	s, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	r := ask(t, s, "dirigent.exempel.se", mdns.TypeA)
	if !r.Authoritative || len(r.Answer) != 1 || r.Answer[0].(*mdns.A).A.String() != "10.20.0.2" {
		t.Fatalf("A: %v", r)
	}
	r = ask(t, s, "LDAP.Exempel.SE", mdns.TypeA)
	if len(r.Answer) != 2 {
		t.Fatalf("CNAME should be followed: %v", r.Answer)
	}
	if r.Answer[0].(*mdns.CNAME).Target != "vard1.exempel.se." || r.Answer[1].(*mdns.A).A.String() != "10.20.0.5" {
		t.Fatalf("CNAME: %v", r.Answer)
	}
	r = ask(t, s, "does-not-exist.exempel.se", mdns.TypeA)
	if r.Rcode != mdns.RcodeNameError || len(r.Ns) != 1 {
		t.Fatalf("NXDOMAIN: %v", r)
	}
	r = ask(t, s, "dirigent.exempel.se", mdns.TypeAAAA)
	if r.Rcode != mdns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Fatalf("NODATA: %v", r)
	}
	r = ask(t, s, "exempel.se", mdns.TypeSOA)
	if len(r.Answer) != 1 {
		t.Fatalf("SOA: %v", r)
	}
	r = ask(t, s, "_ldap._tcp.exempel.se", mdns.TypeSRV)
	if len(r.Answer) != 1 || r.Answer[0].(*mdns.SRV).Port != 389 {
		t.Fatalf("SRV: %v", r)
	}
	r = ask(t, s, "exempel.se", mdns.TypeTXT)
	if len(r.Answer) != 1 || r.Answer[0].(*mdns.TXT).Txt[0] != "v=spf1 -all" {
		t.Fatalf("TXT: %v", r)
	}
	r = ask(t, s, "5.0.20.10.in-addr.arpa", mdns.TypePTR)
	if len(r.Answer) != 1 || r.Answer[0].(*mdns.PTR).Ptr != "vard1.exempel.se." {
		t.Fatalf("PTR: %v", r)
	}
	r = ask(t, s, "example.com", mdns.TypeA)
	if r.Rcode != mdns.RcodeRefused {
		t.Fatalf("without upstream other names should be refused: %v", r)
	}
}

func TestInvalidConfig(t *testing.T) {
	bad := []Config{
		{Zones: []Zone{{Name: "exempel.se", Records: []Record{{Name: "a", Type: "A", Value: "not-an-address"}}}}},
		{Zones: []Zone{{Name: "exempel.se", Records: []Record{{Name: "a", Type: "BOGUS", Value: "x"}}}}},
		{Zones: []Zone{{Name: "exempel.se", Records: []Record{{Name: "a.annat.se.", Type: "A", Value: "1.2.3.4"}}}}},
		{Zones: []Zone{{Name: "exempel.se", Records: []Record{{Name: "a", Type: "CNAME", Value: "b"}, {Name: "a", Type: "A", Value: "1.2.3.4"}}}}},
	}
	for i, c := range bad {
		if _, err := New(c); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestForwardAndServeOverNetwork(t *testing.T) {
	// Upstream server that answers 192.0.2.1 to everything.
	up := &mdns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.1")
		m.Answer = []mdns.RR{rr}
		_ = w.WriteMsg(m)
	})}
	ready := make(chan struct{})
	up.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = up.ListenAndServe() }()
	<-ready
	defer func() { _ = up.Shutdown() }()

	cfg := testConfig()
	cfg.Forwarders = []string{up.PacketConn.LocalAddr().String()}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := l.LocalAddr().String()
	_ = l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.ListenAndServe(ctx, addr) }()

	c := &mdns.Client{Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	var r *mdns.Msg
	for i := 0; i < 50; i++ {
		if r, _, err = c.Exchange(m, addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || len(r.Answer) != 1 || r.Answer[0].(*mdns.A).A.String() != "192.0.2.1" {
		t.Fatalf("vidarebefordran: %v %v", r, err)
	}
	m.SetQuestion("vard1.exempel.se.", mdns.TypeA)
	tcp := &mdns.Client{Net: "tcp", Timeout: 2 * time.Second}
	// UDP and TCP start separately, so TCP may be a moment later.
	for range 50 {
		if r, _, err = tcp.Exchange(m, addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || len(r.Answer) != 1 {
		t.Fatalf("TCP: %v %v", r, err)
	}
}

func TestForwardZone(t *testing.T) {
	// Samba AD's DNS answers 10.20.0.16 to everything in ad.exempel.se.
	ad := &mdns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 10.20.0.16")
		m.Answer = []mdns.RR{rr}
		_ = w.WriteMsg(m)
	})}
	ready := make(chan struct{})
	ad.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = ad.ListenAndServe() }()
	<-ready
	defer func() { _ = ad.Shutdown() }()

	cfg := testConfig()
	cfg.ForwardZones = []ForwardZone{{Name: "ad.exempel.se", Servers: []string{ad.PacketConn.LocalAddr().String()}}}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := ask(t, s, "_ldap._tcp.dc._msdcs.ad.exempel.se", mdns.TypeA)
	if len(r.Answer) != 1 || r.Answer[0].(*mdns.A).A.String() != "10.20.0.16" {
		t.Fatalf("the AD zone was not forwarded: %v", r)
	}
	// The rest of the company's zone is still answered here.
	r = ask(t, s, "vard1.exempel.se", mdns.TypeA)
	if !r.Authoritative || len(r.Answer) != 1 || r.Answer[0].(*mdns.A).A.String() != "10.20.0.5" {
		t.Fatalf("own zone: %v", r)
	}
	if _, err := New(Config{ForwardZones: []ForwardZone{{Name: "ad.exempel.se"}}}); err == nil {
		t.Fatal("zone without servers accepted")
	}
}
