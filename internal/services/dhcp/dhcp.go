// Package dhcp is the company's DHCPv4 server. It hands out addresses from a
// pool, respects fixed addresses and saves leases on disk.
package dhcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/insomniacslk/dhcp/iana"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config is the service's configuration.
type Config struct {
	// Interface is the network card the server listens on, for example br0.
	Interface    string        `json:"interface"`
	ServerIP     string        `json:"serverIP"`
	Subnet       string        `json:"subnet"` // for example 10.20.0.0/24
	RangeStart   string        `json:"rangeStart"`
	RangeEnd     string        `json:"rangeEnd"`
	Router       string        `json:"router,omitempty"`
	DNS          []string      `json:"dns,omitempty"`
	NTP          []string      `json:"ntp,omitempty"`
	Domain       string        `json:"domain,omitempty"`
	LeaseSeconds int           `json:"leaseSeconds,omitempty"`
	Reservations []Reservation `json:"reservations,omitempty"`
	// NetBoot points PXE clients to a boot server (see ADR 0008).
	NetBoot *NetBoot `json:"netBoot,omitempty"`
}

// NetBoot is network boot via TFTP and iPXE.
type NetBoot struct {
	// Server is the TFTP server's address (next-server).
	Server string `json:"server"`
	// BIOSFile and UEFIFile are fetched over TFTP by the computer's PXE firmware,
	// by default undionly.kpxe and snponly.efi (Ubuntu's ipxe.efi is a link
	// to /boot, which does not exist in the container).
	BIOSFile string `json:"biosFile,omitempty"`
	UEFIFile string `json:"uefiFile,omitempty"`
	// IPXEScript is the script iPXE fetches once it has started, for
	// example http://10.20.0.15/boot.ipxe.
	IPXEScript string `json:"ipxeScript"`
}

// Reservation is a fixed address for a MAC address.
type Reservation struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
}

// Service is the DHCP service.
var Service = svc.Service{
	Name:        "dhcp",
	Description: "DHCP for the company network",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		p, err := NewPool(cfg, filepath.Join(env.DataDir, "leases.json"), env.Log)
		if err != nil {
			return err
		}
		srv, err := server4.NewServer(cfg.Interface, &net.UDPAddr{IP: net.IPv4zero, Port: dhcpv4.ServerPort}, p.handler)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", cfg.Interface, err)
		}
		env.Log.Info("listening", "interface", cfg.Interface, "pool", cfg.RangeStart+"–"+cfg.RangeEnd)
		go func() { <-ctx.Done(); _ = srv.Close() }()
		err = srv.Serve()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	},
}

// Lease is an address handed out.
type Lease struct {
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname,omitempty"`
	Expires  time.Time `json:"expires"`
}

// Pool keeps track of addresses and leases.
type Pool struct {
	cfg      Config
	server   netip.Addr
	prefix   netip.Prefix
	start    netip.Addr
	end      netip.Addr
	router   netip.Addr
	dns, ntp []net.IP
	netboot  netip.Addr
	lease    time.Duration
	reserved map[string]Reservation // mac -> reservation
	resIPs   map[netip.Addr]string  // ip -> mac
	path     string
	log      *slog.Logger
	now      func() time.Time

	mu       sync.Mutex
	leases   map[string]*Lease     // mac -> lease
	byIP     map[netip.Addr]string // ip -> mac
	declined map[netip.Addr]time.Time
}

// offerHold is how long an offered address is held for the client.
const offerHold = time.Minute

// NewPool validates the configuration and reads saved leases from path.
func NewPool(cfg Config, path string, log *slog.Logger) (*Pool, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	p := &Pool{cfg: cfg, path: path, log: log, now: time.Now,
		reserved: map[string]Reservation{}, resIPs: map[netip.Addr]string{},
		leases: map[string]*Lease{}, byIP: map[netip.Addr]string{}, declined: map[netip.Addr]time.Time{}}
	var err error
	if p.prefix, err = netip.ParsePrefix(cfg.Subnet); err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	p.prefix = p.prefix.Masked()
	parse := func(field, s string) (netip.Addr, error) {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !p.prefix.Contains(a) {
			return netip.Addr{}, fmt.Errorf("%s %q is not an IPv4 address in %s", field, s, p.prefix)
		}
		return a, nil
	}
	if p.server, err = parse("serverIP", cfg.ServerIP); err != nil {
		return nil, err
	}
	if nb := cfg.NetBoot; nb != nil {
		if p.netboot, err = netip.ParseAddr(nb.Server); err != nil || !p.netboot.Is4() {
			return nil, fmt.Errorf("netBoot.server %q is not an IPv4 address", nb.Server)
		}
		if nb.IPXEScript == "" {
			return nil, fmt.Errorf("netBoot.ipxeScript missing")
		}
		if nb.BIOSFile == "" {
			p.cfg.NetBoot.BIOSFile = "undionly.kpxe"
		}
		if nb.UEFIFile == "" {
			p.cfg.NetBoot.UEFIFile = "snponly.efi"
		}
	}
	if p.start, err = parse("rangeStart", cfg.RangeStart); err != nil {
		return nil, err
	}
	if p.end, err = parse("rangeEnd", cfg.RangeEnd); err != nil {
		return nil, err
	}
	if p.end.Less(p.start) {
		return nil, errors.New("rangeEnd is before rangeStart")
	}
	if cfg.Router != "" {
		if p.router, err = parse("router", cfg.Router); err != nil {
			return nil, err
		}
	}
	for _, list := range []struct {
		in  []string
		out *[]net.IP
	}{{cfg.DNS, &p.dns}, {cfg.NTP, &p.ntp}} {
		for _, s := range list.in {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("invalid address %q", s)
			}
			*list.out = append(*list.out, net.IP(a.AsSlice()))
		}
	}
	p.lease = time.Duration(cfg.LeaseSeconds) * time.Second
	if p.lease == 0 {
		p.lease = 24 * time.Hour
	}
	for _, r := range cfg.Reservations {
		mac, err := net.ParseMAC(r.MAC)
		if err != nil {
			return nil, fmt.Errorf("reservation: %w", err)
		}
		ip, err := parse("reservation", r.IP)
		if err != nil {
			return nil, err
		}
		if other, dup := p.resIPs[ip]; dup {
			return nil, fmt.Errorf("the address %s is reserved for both %s and %s", ip, other, mac)
		}
		r.MAC = mac.String()
		p.reserved[r.MAC] = r
		p.resIPs[ip] = r.MAC
	}
	if err := p.load(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Pool) load() error {
	b, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []*Lease
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("read leases: %w", err)
	}
	for _, l := range list {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil || !p.prefix.Contains(ip) {
			continue // the network has changed
		}
		p.leases[l.MAC] = l
		p.byIP[ip] = l.MAC
	}
	return nil
}

func (p *Pool) saveLocked() {
	list := make([]*Lease, 0, len(p.leases))
	for _, l := range p.leases {
		list = append(list, l)
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, p.path)
		if err == nil {
			return
		}
	}
	p.log.Error("could not save leases", "file", p.path)
}

// Leases returns all valid leases.
func (p *Pool) Leases() []Lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Lease
	for _, l := range p.leases {
		if l.Expires.After(p.now()) {
			out = append(out, *l)
		}
	}
	return out
}

// free says whether ip can be given to mac.
func (p *Pool) freeLocked(ip netip.Addr, mac string) bool {
	if !p.prefix.Contains(ip) || ip == p.server || ip == p.router || ip == p.prefix.Addr() {
		return false
	}
	if owner, ok := p.resIPs[ip]; ok && owner != mac {
		return false
	}
	if until, ok := p.declined[ip]; ok && until.After(p.now()) {
		return false
	}
	if owner, ok := p.byIP[ip]; ok && owner != mac {
		if l := p.leases[owner]; l != nil && l.Expires.After(p.now()) {
			return false
		}
	}
	return true
}

func (p *Pool) inRange(ip netip.Addr) bool {
	return !ip.Less(p.start) && !p.end.Less(ip)
}

// choose picks an address for mac, with requested as a preference.
func (p *Pool) chooseLocked(mac string, requested netip.Addr) (netip.Addr, bool) {
	if r, ok := p.reserved[mac]; ok {
		return netip.MustParseAddr(r.IP), true
	}
	if l, ok := p.leases[mac]; ok {
		ip := netip.MustParseAddr(l.IP)
		if p.inRange(ip) && p.freeLocked(ip, mac) {
			return ip, true
		}
	}
	if requested.IsValid() && p.inRange(requested) && p.freeLocked(requested, mac) {
		return requested, true
	}
	for ip := p.start; !p.end.Less(ip); ip = ip.Next() {
		if p.freeLocked(ip, mac) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func (p *Pool) bindLocked(mac string, ip netip.Addr, hostname string, d time.Duration) {
	if old, ok := p.leases[mac]; ok {
		delete(p.byIP, netip.MustParseAddr(old.IP))
	}
	if prev, ok := p.byIP[ip]; ok && prev != mac {
		delete(p.leases, prev)
	}
	p.leases[mac] = &Lease{MAC: mac, IP: ip.String(), Hostname: hostname, Expires: p.now().Add(d)}
	p.byIP[ip] = mac
}

// Handle answers a DHCP message. nil means no answer.
func (p *Pool) Handle(req *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	if req.OpCode != dhcpv4.OpcodeBootRequest {
		return nil
	}
	mac := req.ClientHWAddr.String()
	p.mu.Lock()
	defer p.mu.Unlock()

	switch req.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		requested, _ := netip.AddrFromSlice(req.RequestedIPAddress().To4())
		ip, ok := p.chooseLocked(mac, requested)
		if !ok {
			p.log.Warn("the address pool is exhausted", "mac", mac)
			return nil
		}
		p.bindLocked(mac, ip, req.HostName(), offerHold)
		return p.reply(req, dhcpv4.MessageTypeOffer, ip)

	case dhcpv4.MessageTypeRequest:
		if sid := req.ServerIdentifier(); sid != nil && !sid.Equal(net.IP(p.server.AsSlice())) {
			// The client chose another server; release our offer.
			if l, ok := p.leases[mac]; ok && l.Expires.Sub(p.now()) <= offerHold {
				delete(p.byIP, netip.MustParseAddr(l.IP))
				delete(p.leases, mac)
			}
			return nil
		}
		want := req.RequestedIPAddress()
		if want == nil || want.IsUnspecified() {
			want = req.ClientIPAddr
		}
		ip, ok := netip.AddrFromSlice(want.To4())
		if !ok || !p.freeLocked(ip, mac) || (!p.inRange(ip) && p.resIPs[ip] != mac) {
			p.log.Info("declining address", "mac", mac, "ip", want.String())
			return p.reply(req, dhcpv4.MessageTypeNak, netip.Addr{})
		}
		if r, reserved := p.reserved[mac]; reserved && r.IP != ip.String() {
			return p.reply(req, dhcpv4.MessageTypeNak, netip.Addr{})
		}
		host := req.HostName()
		if l, ok := p.leases[mac]; ok && host == "" {
			host = l.Hostname
		}
		if r, ok := p.reserved[mac]; ok && r.Hostname != "" {
			host = r.Hostname
		}
		p.bindLocked(mac, ip, host, p.lease)
		p.saveLocked()
		p.log.Info("address handed out", "mac", mac, "ip", ip.String(), "name", host)
		return p.reply(req, dhcpv4.MessageTypeAck, ip)

	case dhcpv4.MessageTypeRelease:
		if l, ok := p.leases[mac]; ok && l.IP == req.ClientIPAddr.String() {
			delete(p.byIP, netip.MustParseAddr(l.IP))
			delete(p.leases, mac)
			p.saveLocked()
		}
		return nil

	case dhcpv4.MessageTypeDecline:
		if ip, ok := netip.AddrFromSlice(req.RequestedIPAddress().To4()); ok {
			p.declined[ip] = p.now().Add(10 * time.Minute)
			delete(p.byIP, ip)
			delete(p.leases, mac)
			p.log.Warn("the client declined the address, it is already in use", "ip", ip.String(), "mac", mac)
		}
		return nil

	case dhcpv4.MessageTypeInform:
		return p.reply(req, dhcpv4.MessageTypeAck, netip.Addr{})
	}
	return nil
}

func (p *Pool) reply(req *dhcpv4.DHCPv4, typ dhcpv4.MessageType, ip netip.Addr) *dhcpv4.DHCPv4 {
	mods := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(typ),
		dhcpv4.WithServerIP(net.IP(p.server.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(p.server.AsSlice()))),
	}
	if typ != dhcpv4.MessageTypeNak {
		mods = append(mods, dhcpv4.WithNetmask(net.CIDRMask(p.prefix.Bits(), 32)))
		if p.router.IsValid() {
			mods = append(mods, dhcpv4.WithRouter(net.IP(p.router.AsSlice())))
		}
		if len(p.dns) > 0 {
			mods = append(mods, dhcpv4.WithDNS(p.dns...))
		}
		if len(p.ntp) > 0 {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptNTPServers(p.ntp...)))
		}
		if p.cfg.Domain != "" {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDomainName(p.cfg.Domain)))
		}
		if f := p.bootFile(req); f != "" {
			mods = append(mods, dhcpv4.WithServerIP(net.IP(p.netboot.AsSlice())),
				dhcpv4.WithOption(dhcpv4.OptTFTPServerName(p.netboot.String())),
				dhcpv4.WithOption(dhcpv4.OptBootFileName(f)))
		}
		if ip.IsValid() {
			mods = append(mods, dhcpv4.WithYourIP(net.IP(ip.AsSlice())))
			d := p.lease
			mods = append(mods, dhcpv4.WithLeaseTime(uint32(d.Seconds())),
				dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(d/2)),
				dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(d*7/8)))
		}
	}
	resp, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		return nil
	}
	return resp
}

// bootFile picks the boot file for a PXE client: the iPXE script if the client
// already runs iPXE, otherwise iPXE for UEFI or BIOS. Empty for ordinary clients.
func (p *Pool) bootFile(req *dhcpv4.DHCPv4) string {
	nb := p.cfg.NetBoot
	if nb == nil {
		return ""
	}
	for _, uc := range req.UserClass() {
		if uc == "iPXE" {
			return nb.IPXEScript
		}
	}
	if !strings.HasPrefix(req.ClassIdentifier(), "PXEClient") {
		return ""
	}
	for _, a := range req.ClientArch() {
		switch a {
		case iana.EFI_X86_64, iana.EFI_BC:
			return nb.UEFIFile
		case iana.INTEL_X86PC:
			return nb.BIOSFile
		}
	}
	return ""
}

func (p *Pool) handler(conn net.PacketConn, peer net.Addr, req *dhcpv4.DHCPv4) {
	resp := p.Handle(req)
	if resp == nil {
		return
	}
	dst := replyAddr(req, peer)
	if _, err := conn.WriteTo(resp.ToBytes(), dst); err != nil {
		p.log.Warn("could not send a reply", "to", dst.String(), "error", err)
	}
}

// replyAddr picks where the reply is sent according to RFC 2131 4.1.
func replyAddr(req *dhcpv4.DHCPv4, peer net.Addr) net.Addr {
	switch {
	case !req.GatewayIPAddr.IsUnspecified():
		return &net.UDPAddr{IP: req.GatewayIPAddr, Port: dhcpv4.ServerPort}
	case !req.ClientIPAddr.IsUnspecified():
		return &net.UDPAddr{IP: req.ClientIPAddr, Port: dhcpv4.ClientPort}
	default:
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
	}
}

// String makes leases readable in logs.
func (l Lease) String() string {
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", l.MAC, l.IP, l.Hostname))
}
