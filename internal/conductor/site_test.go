package conductor

import (
	"net/netip"
	"testing"
)

func TestPlanAddresses(t *testing.T) {
	cases := []struct{ in, router, start, end string }{
		{"10.20.0.0/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"10.20.0.7/24", "10.20.0.1", "10.20.0.100", "10.20.0.249"},
		{"172.16.0.0/16", "172.16.0.1", "172.16.0.100", "172.16.0.249"},
		{"192.168.5.0/25", "192.168.5.1", "192.168.5.64", "192.168.5.126"},
	}
	for _, c := range cases {
		p, err := PlanAddresses(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if p.Router.String() != c.router || p.RangeStart.String() != c.start || p.RangeEnd.String() != c.end {
			t.Errorf("%s: %+v", c.in, p)
		}
	}
	// In a /27 DHCP hands out the upper part, above the services' addresses.
	p, err := PlanAddresses("192.168.5.32/27")
	if err != nil {
		t.Fatal(err)
	}
	if p.RangeEnd.String() != "192.168.5.62" || p.RangeStart.Compare(netip.MustParseAddr("192.168.5.48")) < 0 {
		t.Errorf("/27: %+v", p)
	}
	for n, a := range p.Services {
		if a.Compare(p.RangeStart) >= 0 {
			t.Errorf("%s (%s) is in the DHCP range from %s", n, a, p.RangeStart)
		}
	}
	for _, bad := range []string{"", "10.20.0.0", "8.8.8.0/24", "10.0.0.0/8", "10.20.0.0/29", "fd00::/64"} {
		if _, err := PlanAddresses(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// The services' addresses keep their order: changing it would move the
// services' addresses in a running company.
func TestServiceAddressOrder(t *testing.T) {
	p, err := PlanAddresses("10.20.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[ServiceName]string{SvcID: "10.20.0.10", SvcVault: "10.20.0.12", SvcDeploy: "10.20.0.16", SvcBackup: "10.20.0.20", SvcCCCP: "10.20.0.21", SvcGit: "10.20.0.22", SvcIntranet: "10.20.0.23", SvcMail: "10.20.0.24"} {
		if got := p.Services[n].String(); got != want {
			t.Errorf("%s: %s, want %s", n, got, want)
		}
	}
	s := &Site{Domain: "contoso.se", Addr: p}
	if s.Name(SvcVault) != "valv.contoso.se" || s.Issuer() != "https://id.contoso.se" || s.Realm() != "ad.contoso.se" ||
		s.Hosts(SvcID)["id.contoso.se"] != "10.20.0.10" {
		t.Fatalf("%s %s %s %v", s.Name(SvcVault), s.Issuer(), s.Realm(), s.Hosts(SvcID))
	}
}
