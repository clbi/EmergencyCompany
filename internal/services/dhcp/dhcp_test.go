package dhcp

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
)

func cfg() Config {
	return Config{
		Interface: "br0", ServerIP: "10.20.0.5", Subnet: "10.20.0.0/24",
		RangeStart: "10.20.0.100", RangeEnd: "10.20.0.102",
		Router: "10.20.0.1", DNS: []string{"10.20.0.5"}, NTP: []string{"10.20.0.5"}, Domain: "exempel.se",
		LeaseSeconds: 3600,
		Reservations: []Reservation{{MAC: "52:54:00:00:00:99", IP: "10.20.0.20", Hostname: "skrivare"}},
	}
}

func discover(t *testing.T, mac string, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	t.Helper()
	hw, _ := net.ParseMAC(mac)
	m, err := dhcpv4.NewDiscovery(hw, mods...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func request(t *testing.T, offer *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	t.Helper()
	m, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDoraAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	p, err := NewPool(cfg(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	offer := p.Handle(discover(t, "52:54:00:00:00:01", dhcpv4.WithOption(dhcpv4.OptHostName("pc1"))))
	if offer == nil || offer.MessageType() != dhcpv4.MessageTypeOffer || offer.YourIPAddr.String() != "10.20.0.100" {
		t.Fatalf("offer: %v", offer)
	}
	if offer.Router()[0].String() != "10.20.0.1" || offer.DNS()[0].String() != "10.20.0.5" || offer.DomainName() != "exempel.se" {
		t.Fatalf("options missing: %v", offer.Summary())
	}
	ack := p.Handle(request(t, offer))
	if ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck || ack.YourIPAddr.String() != "10.20.0.100" {
		t.Fatalf("ack: %v", ack)
	}
	if ack.IPAddressLeaseTime(0) != time.Hour {
		t.Fatalf("lease-tid %v", ack.IPAddressLeaseTime(0))
	}

	// The same client gets the same address again, even after a restart.
	p2, err := NewPool(cfg(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l := p2.Leases(); len(l) != 1 || l[0].Hostname != "pc1" {
		t.Fatalf("leases: %v", l)
	}
	offer = p2.Handle(discover(t, "52:54:00:00:00:01"))
	if offer.YourIPAddr.String() != "10.20.0.100" {
		t.Fatalf("fick %s", offer.YourIPAddr)
	}

	// Another client gets the next address.
	offer = p2.Handle(discover(t, "52:54:00:00:00:02"))
	if offer.YourIPAddr.String() != "10.20.0.101" {
		t.Fatalf("fick %s", offer.YourIPAddr)
	}
}

func TestReservationAndNak(t *testing.T) {
	p, _ := NewPool(cfg(), filepath.Join(t.TempDir(), "l.json"), nil)
	offer := p.Handle(discover(t, "52:54:00:00:00:99"))
	if offer.YourIPAddr.String() != "10.20.0.20" {
		t.Fatalf("reservation: %s", offer.YourIPAddr)
	}
	ack := p.Handle(request(t, offer))
	if ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatal("the reservation was not honoured")
	}
	if l := p.Leases(); len(l) != 1 || l[0].Hostname != "skrivare" {
		t.Fatalf("%v", l)
	}

	// Another client may not take the reserved address.
	hw, _ := net.ParseMAC("52:54:00:00:00:03")
	req, _ := dhcpv4.New(dhcpv4.WithHwAddr(hw), dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("10.20.0.20"))))
	if r := p.Handle(req); r == nil || r.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("expected NAK: %v", r)
	}
}

func TestPoolExhaustionAndRelease(t *testing.T) {
	p, _ := NewPool(cfg(), filepath.Join(t.TempDir(), "l.json"), nil)
	macs := []string{"52:54:00:00:00:01", "52:54:00:00:00:02", "52:54:00:00:00:03"}
	var acks []*dhcpv4.DHCPv4
	for _, m := range macs {
		o := p.Handle(discover(t, m))
		if o == nil {
			t.Fatalf("no offer for %s", m)
		}
		acks = append(acks, p.Handle(request(t, o)))
	}
	if p.Handle(discover(t, "52:54:00:00:00:04")) != nil {
		t.Fatal("poolen borde vara slut")
	}
	rel, _ := dhcpv4.NewReleaseFromACK(acks[0])
	p.Handle(rel)
	if o := p.Handle(discover(t, "52:54:00:00:00:04")); o == nil || o.YourIPAddr.String() != "10.20.0.100" {
		t.Fatalf("released address was not reused: %v", o)
	}
}

func TestInvalidConfig(t *testing.T) {
	bad := cfg()
	bad.RangeEnd = "10.30.0.5"
	if _, err := NewPool(bad, filepath.Join(t.TempDir(), "l.json"), nil); err == nil {
		t.Fatal("address outside the network accepted")
	}
	bad = cfg()
	bad.Reservations = append(bad.Reservations, Reservation{MAC: "52:54:00:00:00:98", IP: "10.20.0.20"})
	if _, err := NewPool(bad, filepath.Join(t.TempDir(), "l.json"), nil); err == nil {
		t.Fatal("double reservation accepted")
	}
}

func TestReplyAddr(t *testing.T) {
	m, _ := dhcpv4.New()
	if a := replyAddr(m, nil).String(); a != "255.255.255.255:68" {
		t.Fatal(a)
	}
	m.ClientIPAddr = net.ParseIP("10.20.0.100")
	if a := replyAddr(m, nil).String(); a != "10.20.0.100:68" {
		t.Fatal(a)
	}
	m.GatewayIPAddr = net.ParseIP("10.30.0.1")
	if a := replyAddr(m, nil).String(); a != "10.30.0.1:67" {
		t.Fatal(a)
	}
}

func TestNetBoot(t *testing.T) {
	c := cfg()
	c.NetBoot = &NetBoot{Server: "10.20.0.15", IPXEScript: "http://10.20.0.15/boot.ipxe"}
	p, err := NewPool(c, filepath.Join(t.TempDir(), "leases.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	pxe := func(arch iana.Arch) dhcpv4.Modifier {
		return func(d *dhcpv4.DHCPv4) {
			d.UpdateOption(dhcpv4.OptClassIdentifier("PXEClient:Arch:00007:UNDI:003016"))
			d.UpdateOption(dhcpv4.OptClientArch(arch))
		}
	}
	cases := []struct {
		name string
		mod  dhcpv4.Modifier
		want string
	}{
		{"vanlig klient", func(*dhcpv4.DHCPv4) {}, ""},
		{"UEFI", pxe(iana.EFI_X86_64), "snponly.efi"},
		{"BIOS", pxe(iana.INTEL_X86PC), "undionly.kpxe"},
		{"iPXE", func(d *dhcpv4.DHCPv4) { d.UpdateOption(dhcpv4.OptUserClass("iPXE")) }, "http://10.20.0.15/boot.ipxe"},
	}
	for _, tc := range cases {
		offer := p.Handle(discover(t, "52:54:00:00:01:01", tc.mod))
		if offer == nil {
			t.Fatalf("%s: no offer", tc.name)
		}
		if got := offer.BootFileNameOption(); got != tc.want {
			t.Errorf("%s: bootfil %q, vill ha %q", tc.name, got, tc.want)
		}
		if tc.want != "" && !offer.ServerIPAddr.Equal(net.ParseIP("10.20.0.15")) {
			t.Errorf("%s: next-server %v", tc.name, offer.ServerIPAddr)
		}
	}
	c.NetBoot = &NetBoot{Server: "x"}
	if _, err := NewPool(c, filepath.Join(t.TempDir(), "l.json"), nil); err == nil {
		t.Fatal("invalid netBoot accepted")
	}
}
