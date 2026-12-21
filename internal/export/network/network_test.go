package network

import (
	"net"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

const dhcpXML = `<?xml version="1.0" encoding="utf-8"?>
<DHCPServer>
  <MajorVersion>10</MajorVersion>
  <IPv4>
    <OptionValues>
      <OptionValue><OptionId>6</OptionId><Value>10.0.0.2</Value><Value>10.0.0.3</Value></OptionValue>
      <OptionValue><OptionId>15</OptionId><Value>corp.exempel.se</Value></OptionValue>
    </OptionValues>
    <Scopes>
      <Scope>
        <ScopeId>10.0.0.0</ScopeId>
        <Name>Kontor</Name>
        <SubnetMask>255.255.255.0</SubnetMask>
        <StartRange>10.0.0.100</StartRange>
        <EndRange>10.0.0.250</EndRange>
        <LeaseDuration>8.00:00:00</LeaseDuration>
        <State>Active</State>
        <ExclusionRanges><IPRange><StartRange>10.0.0.100</StartRange><EndRange>10.0.0.110</EndRange></IPRange></ExclusionRanges>
        <OptionValues>
          <OptionValue><OptionId>3</OptionId><Value>10.0.0.1</Value></OptionValue>
          <OptionValue><OptionId>42</OptionId><Value>10.0.0.2</Value></OptionValue>
        </OptionValues>
        <Reservations>
          <Reservation><Name>skrivare-1</Name><IPAddress>10.0.0.50</IPAddress><ClientId>00-11-22-aa-bb-cc</ClientId><Type>Both</Type><Description>HP i receptionen</Description></Reservation>
        </Reservations>
      </Scope>
      <Scope>
        <ScopeId>10.0.8.0</ScopeId>
        <Name>Gäst</Name>
        <SubnetMask>255.255.255.128</SubnetMask>
        <StartRange>10.0.8.10</StartRange>
        <EndRange>10.0.8.120</EndRange>
        <LeaseDuration>0.04:00:00</LeaseDuration>
        <State>Inactive</State>
      </Scope>
    </Scopes>
  </IPv4>
</DHCPServer>`

func TestParseWindowsDHCP(t *testing.T) {
	scopes, err := ParseWindowsDHCP(strings.NewReader(dhcpXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 {
		t.Fatalf("%+v", scopes)
	}
	s := scopes[0]
	if s.Subnet != "10.0.0.0/24" || s.Start != "10.0.0.100" || !s.Active || s.Lease != "192h0m0s" ||
		strings.Join(s.Router, ",") != "10.0.0.1" || strings.Join(s.DNS, ",") != "10.0.0.2,10.0.0.3" ||
		s.DomainName != "corp.exempel.se" || s.Options["42"] != "10.0.0.2" || len(s.Exclusions) != 1 {
		t.Fatalf("kontor: %+v", s)
	}
	if len(s.Reservations) != 1 || s.Reservations[0].MAC != "00:11:22:aa:bb:cc" || s.Reservations[0].IP != "10.0.0.50" {
		t.Fatalf("reservationer: %+v", s.Reservations)
	}
	if g := scopes[1]; g.Subnet != "10.0.8.0/25" || g.Active || g.Lease != "4h0m0s" {
		t.Fatalf("guest: %+v", g)
	}
	if got := SuggestSubnet(scopes); got != "10.0.0.0/24" {
		t.Fatalf("suggestion: %q", got)
	}
	if _, err := ParseWindowsDHCP(strings.NewReader("<annat/>")); err == nil {
		t.Fatal("accepted the wrong file")
	}
}

func TestAXFR(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rrs := []string{
		"exempel.lan. 3600 IN SOA ns.exempel.lan. h.exempel.lan. 1 2 3 4 5",
		"exempel.lan. 3600 IN NS ns.exempel.lan.",
		"exempel.lan. 3600 IN MX 10 mail.exempel.lan.",
		"intranat.exempel.lan. 600 IN A 10.0.0.5",
		"_ldap._tcp.exempel.lan. 600 IN SRV 0 100 389 dc.exempel.lan.",
		"exempel.lan. 3600 IN SOA ns.exempel.lan. h.exempel.lan. 1 2 3 4 5",
	}
	srv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		ch := make(chan *mdns.Envelope)
		tr := new(mdns.Transfer)
		go func() {
			var out []mdns.RR
			for _, s := range rrs {
				rr, _ := mdns.NewRR(s)
				out = append(out, rr)
			}
			ch <- &mdns.Envelope{RR: out}
			close(ch)
		}()
		_ = tr.Out(w, r, ch)
		w.Hijack()
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	z, err := AXFR("Exempel.lan", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range z.Records {
		got = append(got, r.Name+" "+r.Type+" "+r.Value)
	}
	want := "@ NS ns.exempel.lan.|@ MX 10 mail.exempel.lan.|_ldap._tcp SRV 0 100 389 dc.exempel.lan.|intranat A 10.0.0.5"
	if strings.Join(got, "|") != want {
		t.Fatalf("poster:\n%s\nvill ha\n%s", strings.Join(got, "|"), want)
	}
	if !z.Records[0].AD || z.Records[1].AD || !z.Records[2].AD {
		t.Fatalf("AD-markering: %+v", z.Records)
	}
}
