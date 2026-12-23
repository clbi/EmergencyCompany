// Package nettest tests the way out to the internet through a network card and
// says what to try when it does not work (ADR 0031). The host agent runs it on
// the router host, so that it works before the firewall and DNS are set up.
//
// The checks go from the cable and outwards, and each one needs the ones
// before it. The first one that fails is therefore where to start looking.
package nettest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hostnet"
)

// PublicDNS are public DNS servers (Quad9 and Cloudflare), used to tell a
// broken connection from broken DNS.
var PublicDNS = []string{"9.9.9.9", "1.1.1.1"}

// PublicAddresses answer on TCP 443 and are reached without DNS.
var PublicAddresses = []string{"9.9.9.9:443", "1.1.1.1:443", "8.8.8.8:443"}

// LookupName is a name that always exists on the internet.
const LookupName = "www.msftconnecttest.com"

// maxClockError is how wrong the clock may be. Sign-in to Windows (Kerberos)
// stops working at five minutes.
const maxClockError = 5 * time.Minute

// webProbe is a page over plain HTTP with known contents. A sign-in page at a
// hotel or in a 4G router answers with something else.
type webProbe struct {
	host, path string
	status     int
	body       string
}

var webProbes = []webProbe{
	{LookupName, "/connecttest.txt", http.StatusOK, "Microsoft Connect Test"},
	{"connectivitycheck.gstatic.com", "/generate_204", http.StatusNoContent, ""},
}

// secureHosts are what the installation fetches from: releases, container
// images and Windows.
var secureHosts = []string{"github.com", "registry-1.docker.io", "www.microsoft.com"}

// Tester runs the test. The fields are the machine and the network; New gives
// the real ones and the tests replace them.
type Tester struct {
	Cards       func() ([]agentapi.Interface, error)
	Routes      func() []hostnet.Route
	Nameservers func() []string
	// Neighbour says whether addr answers on the card's own network (ARP).
	Neighbour func(ctx context.Context, card string, addr netip.Addr) bool
	// Dial opens a TCP connection to an IP address and port through the card.
	Dial func(ctx context.Context, card, addr string) (net.Conn, error)
	// Lookup asks a DNS server for a name's IPv4 addresses.
	Lookup func(ctx context.Context, server, name string) ([]netip.Addr, error)
	Now    func() time.Time
	// Roots are the CAs for HTTPS; nil means the machine's.
	Roots *x509.CertPool
	// Timeout is for each attempt.
	Timeout time.Duration
}

// New gives a tester for this machine.
func New() *Tester {
	return &Tester{
		Cards:       hostnet.Default.Interfaces,
		Routes:      hostnet.Default.DefaultRoutes,
		Nameservers: hostnet.Default.Nameservers,
		Neighbour:   neighbour,
		Dial:        dialThrough,
		Lookup:      Lookup,
		Now:         time.Now,
		Timeout:     5 * time.Second,
	}
}

// titles are the checks in order.
var titles = []struct{ id, title string }{
	{"cable", "Network card and cable"},
	{"address", "Address from the internet provider"},
	{"gateway", "The provider's router"},
	{"internet", "Contact with the internet"},
	{"dns", "Names on the internet (DNS)"},
	{"web", "Web pages"},
	{"https", "Secure connections (HTTPS)"},
	{"clock", "The clock"},
}

// run is one test in progress.
type run struct {
	*Tester
	wan    string
	card   agentapi.Interface
	cards  []agentapi.Interface
	server string // a DNS server that answers
	date   time.Time
}

type result struct {
	state  agentapi.CheckState
	detail string
	help   []string
}

func ok(format string, a ...any) result {
	return result{state: agentapi.CheckOK, detail: fmt.Sprintf(format, a...)}
}

func failed(detail string, help ...string) result {
	return result{agentapi.CheckFailed, detail, help}
}

func warning(detail string, help ...string) result {
	return result{agentapi.CheckWarning, detail, help}
}

func skipped(detail string) result { return result{state: agentapi.CheckSkipped, detail: detail} }

// Run tests the way out through the card wan.
func (t *Tester) Run(ctx context.Context, wan string) agentapi.InternetTest {
	r := &run{Tester: t, wan: wan}
	res := map[string]result{}
	// Without a cable, an address and a gateway the rest can only fail.
	stopped := false
	for _, c := range []struct {
		id string
		f  func(context.Context) result
	}{{"cable", r.cable}, {"address", r.address}, {"gateway", r.gateway}} {
		if stopped {
			break
		}
		res[c.id] = c.f(ctx)
		stopped = res[c.id].state == agentapi.CheckFailed
	}
	if !stopped {
		res["internet"] = r.internet(ctx)
		res["dns"] = r.dns(ctx)
		if r.server != "" {
			res["web"] = r.web(ctx)
			res["https"] = r.https(ctx)
			res["clock"] = r.clock()
			// Some networks only let web traffic to certain addresses through.
			if res["internet"].state == agentapi.CheckFailed && res["web"].state == agentapi.CheckOK {
				res["internet"] = warning("web pages work, but not direct connections to "+strings.Join(PublicAddresses, ", "),
					"A firewall between us and the internet probably blocks some addresses. The installation can go on.")
			}
		}
	}
	out := agentapi.InternetTest{}
	for _, c := range titles {
		v, done := res[c.id]
		if !done {
			v = skipped("it needs the checks above")
		}
		out.Checks = append(out.Checks, agentapi.InternetCheck{ID: c.id, Title: c.title, State: v.state, Detail: v.detail, Help: v.help})
	}
	return out
}

// cable checks that the card exists, is on and has a link.
func (r *run) cable(context.Context) result {
	var err error
	if r.cards, err = r.Cards(); err != nil {
		return failed("could not list the network cards: " + err.Error())
	}
	i := slices.IndexFunc(r.cards, func(c agentapi.Interface) bool { return c.Name == r.wan })
	if i < 0 {
		return failed("the host has no network card named "+r.wan,
			"If it is a USB network adapter, check that it is plugged in, and restart the host.",
			"Choose another card in the list above.")
	}
	r.card = r.cards[i]
	if !r.card.Up {
		return failed(r.wan+" is turned off", "Restart the host. If the card is still off it is broken or lacks a driver; use another card, for example a USB network adapter.")
	}
	if r.card.NoCable {
		help := []string{
			"Check that the cable is pushed in at both ends and that the internet provider's equipment is switched on. The lights at the socket should be lit.",
			"Try another cable, and another socket on the provider's equipment.",
		}
		// The most common mistake is the cable in the wrong socket. br0 is the
		// company network, which is meant to have one.
		var others []string
		for _, c := range r.cards {
			if c.Name != r.wan && c.Name != "br0" && c.Up && !c.NoCable {
				others = append(others, c.Name)
			}
		}
		if len(others) > 0 {
			help = append([]string{fmt.Sprintf("The cable may be in the wrong socket: there is a cable with contact in %s. The MAC address of %s is %s; it is sometimes printed next to the socket.",
				strings.Join(others, " and "), r.wan, r.card.MAC)}, help...)
		}
		return failed(r.wan+" has no contact with anything at the other end of the cable", help...)
	}
	return ok("%s has a cable with contact (MAC address %s)", r.wan, r.card.MAC)
}

// address checks that the card has got an address that does not clash with
// the company network.
func (r *run) address(context.Context) result {
	var addrs []netip.Prefix
	for _, a := range r.card.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && !p.Addr().IsLinkLocalUnicast() {
			addrs = append(addrs, p)
		}
	}
	if len(addrs) == 0 {
		return failed(r.wan+" has a cable but has not been given an address (no answer from DHCP)",
			"Wait a minute and test again. It takes a while after the cable is plugged in.",
			"Switch the provider's equipment off, wait five minutes and switch it on again. Many providers only give an address to the first device they see, and still remember the old router.",
			"Plug an ordinary computer into the same cable. If it does not get internet either, the fault is at the provider: call their support and give them the MAC address "+r.card.MAC+".",
			"If the provider requires a fixed address, a sign-in (PPPoE) or a VLAN, put a router of your own in between, set it up with their details and connect "+r.wan+" to it. The host itself only supports DHCP.",
			"In a hurry: connect a 4G or 5G router with a network socket instead.")
	}
	for _, c := range r.cards {
		if c.Name == r.wan {
			continue
		}
		for _, a := range c.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				continue
			}
			for _, w := range addrs {
				if p.Overlaps(w) {
					return failed(fmt.Sprintf("%s has the address %s, which is in the same network as %s (%s)", r.wan, w, c.Name, p),
						"Check that the cable from "+r.wan+" goes to the internet provider and not to the company's new switch.",
						"If it does go to the provider, their router uses the same network as the company's. Change the network in the provider's router, for example to 192.168.50.0/24.")
				}
			}
		}
	}
	var s []string
	for _, a := range addrs {
		s = append(s, a.String())
	}
	return ok("%s has the address %s", r.wan, strings.Join(s, ", "))
}

// gateway checks that traffic to the internet goes out through the card and
// that the router there answers.
func (r *run) gateway(ctx context.Context) result {
	routes := r.Routes()
	i := slices.IndexFunc(routes, func(x hostnet.Route) bool { return x.Iface == r.wan })
	if i < 0 {
		help := []string{
			"The equipment gave an address but did not say where the internet is. Check that the cable goes to the provider's router and not to a switch or an access point without internet.",
			"Restart the provider's equipment and test again.",
		}
		if len(routes) > 0 {
			return failed(fmt.Sprintf("%s has no route to the internet; the host uses %s instead", r.wan, routes[0].Iface),
				append([]string{fmt.Sprintf("If the internet cable is in %s, choose that card in the list above.", routes[0].Iface)}, help...)...)
		}
		return failed(r.wan+" got an address but no route to the internet", help...)
	}
	if i > 0 {
		return failed(fmt.Sprintf("the host sends traffic to the internet through %s instead of %s", routes[0].Iface, r.wan),
			fmt.Sprintf("Unplug the cable from %s if it goes to another network with internet, for example the old one.", routes[0].Iface),
			fmt.Sprintf("If %s is the internet cable, choose that card in the list above.", routes[0].Iface))
	}
	gw := routes[0].Gateway
	if !gw.IsValid() {
		return ok("traffic to the internet goes straight out through %s", r.wan)
	}
	if !r.Neighbour(ctx, r.wan, gw) {
		return failed(fmt.Sprintf("the provider's router %s does not answer", gw),
			"Restart the provider's equipment, wait until its lights are steady and test again.",
			"If the cable was moved recently, unplug it for ten seconds so that the host asks for a new address.")
	}
	return ok("%s answers", gw)
}

// internet connects to public addresses without DNS.
func (r *run) internet(ctx context.Context) result {
	n, _ := first(ctx, PublicAddresses, func(ctx context.Context, a string) error {
		ctx, cancel := context.WithTimeout(ctx, r.Timeout)
		defer cancel()
		c, err := r.Dial(ctx, r.wan, a)
		if err == nil {
			_ = c.Close()
		}
		return err
	})
	if n >= 0 {
		return ok("%s answers", PublicAddresses[n])
	}
	return failed("the provider's router answers, but nothing on the internet does ("+strings.Join(PublicAddresses, ", ")+")",
		"Look at the provider's equipment: the light for internet (often called WAN, DSL, PON or Online) should be steady. Restart it if not.",
		"Look for a known outage at the provider, with a phone on the mobile network, or call their support.",
		"With a 4G or 5G router: check the signal, that the SIM card has data left and that the PIN is entered.",
		"If there is a firewall in between, it must let the host out.")
}

// dns asks the provider's DNS servers, which the company's DNS forwards to.
func (r *run) dns(ctx context.Context) result {
	ask := func(servers []string) (good, bad []string) {
		errs := each(ctx, servers, func(ctx context.Context, s string) error {
			ctx, cancel := context.WithTimeout(ctx, r.Timeout)
			defer cancel()
			_, err := r.Lookup(ctx, s, LookupName)
			return err
		})
		for i, s := range servers {
			if errs[i] == nil {
				good = append(good, s)
			} else {
				bad = append(bad, s)
			}
		}
		return good, bad
	}
	own := r.Nameservers()
	good, bad := ask(own)
	if len(good) > 0 {
		r.server = good[0]
		if len(bad) > 0 {
			return warning(fmt.Sprintf("answer from %s, but not from %s", strings.Join(good, " and "), strings.Join(bad, " and ")),
				"It works, but looking up names can be slow. Restart the provider's equipment if it does not go away.")
		}
		return ok("answer from %s", strings.Join(good, " and "))
	}
	public, _ := ask(PublicDNS)
	if len(public) > 0 {
		r.server = public[0]
		if len(own) == 0 {
			return ok("the provider did not give any DNS server, so %s is used", strings.Join(public, " and "))
		}
		return failed(fmt.Sprintf("no answer from the provider's DNS server (%s), but there is one from %s", strings.Join(own, ", "), strings.Join(public, " and ")),
			"Restart the provider's equipment and test again.",
			"If there is a router of your own in between, set its DNS servers to "+strings.Join(PublicDNS, " and ")+", and unplug the cable from "+r.wan+" for ten seconds so that the host gets them.")
	}
	if len(own) == 0 {
		return failed("no DNS server answers (tried "+strings.Join(PublicDNS, " and ")+")",
			"If the check above failed too, start with that one.",
			"Otherwise something blocks DNS (UDP port 53) on the way out, for example a firewall in between.")
	}
	return failed("no DNS server answers (tried "+strings.Join(append(slices.Clone(own), PublicDNS...), ", ")+")",
		"If the check above failed too, start with that one.",
		"Otherwise something blocks DNS (UDP port 53) on the way out, for example a firewall in between.")
}

// open connects to a host by name through the card.
func (r *run) open(ctx context.Context, host, port string) (net.Conn, error) {
	addrs, err := r.Lookup(ctx, r.server, host)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	return r.Dial(ctx, r.wan, net.JoinHostPort(addrs[0].String(), port))
}

// web fetches pages with known contents over plain HTTP.
func (r *run) web(ctx context.Context) result {
	client := &http.Client{
		Timeout: 2 * r.Timeout,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return r.open(ctx, host, port)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var mu sync.Mutex
	wrong := ""
	var date time.Time
	n, errs := first(ctx, webProbes, func(ctx context.Context, p webProbe) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.host+p.path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if resp.StatusCode != p.status || strings.TrimSpace(string(b)) != p.body {
			wrong = p.host
			if l := resp.Header.Get("Location"); l != "" {
				wrong += " (we were sent to " + l + ")"
			}
			return errors.New("another page answered")
		}
		if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			date = d
		}
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	r.date = date
	switch {
	case n >= 0:
		return ok("%s answers", webProbes[n].host)
	case wrong != "":
		return failed("another page than the right one answered for "+wrong,
			"The network probably has a sign-in page, as at hotels, or the subscription has to be activated. Connect an ordinary computer to the same cable, open http://"+LookupName+" in its web browser and do what the page says.",
			"With a 4G or 5G router: open its own page and check the PIN and the data allowance.",
			"The sign-in may only apply to the computer you used. Then put a router of your own in between and sign in through it.")
	default:
		return failed("no web page answers: "+errText(errs),
			"If a check above failed, start with that one.",
			"Otherwise a firewall in between probably requires a proxy or blocks web traffic (TCP ports 80 and 443). It must let the host out.")
	}
}

// https checks that nothing on the way breaks encrypted connections.
func (r *run) https(ctx context.Context) result {
	errs := each(ctx, secureHosts, func(ctx context.Context, host string) error {
		ctx, cancel := context.WithTimeout(ctx, 2*r.Timeout)
		defer cancel()
		c, err := r.open(ctx, host, "443")
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		if err := tls.Client(c, &tls.Config{ServerName: host, RootCAs: r.Roots, MinVersion: tls.VersionTLS12, Time: r.Now}).HandshakeContext(ctx); err != nil {
			return &handshakeError{err}
		}
		return nil
	})
	var bad []string
	var problems []error
	for i, err := range errs {
		if err != nil {
			bad = append(bad, secureHosts[i])
			problems = append(problems, err)
		}
	}
	if len(bad) == 0 {
		return ok("%s answer with valid certificates", strings.Join(secureHosts, ", "))
	}
	// The certificates first: they say the most about what is wrong.
	err := errors.Join(problems...)
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var shake *handshakeError
	var help []string
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		help = []string{"The host's clock is probably wrong, see the check of the clock below. Set the right time in the host's firmware (BIOS) and restart it."}
	case errors.As(err, &unknown), errors.As(err, &name), errors.As(err, &invalid):
		help = []string{"Something on the way opens encrypted traffic, for example a firewall with \"HTTPS inspection\" or a sign-in page. Turn it off for the host, or connect the host straight to the provider."}
	case errors.As(err, &shake) && isTimeout(shake.err):
		help = []string{"The connection opens but large packets do not get through. It is often a wrong MTU in a router in between, usual with PPPoE and 4G: set the MTU to 1492 there, or 1400 if that does not help.",
			"Restart the provider's equipment and test again."}
	default:
		help = []string{"If a check above failed, start with that one.",
			"Otherwise a firewall or filter in between blocks them (TCP port 443). It must let the host out."}
	}
	detail := fmt.Sprintf("%s cannot be reached securely: %s", strings.Join(bad, ", "), errText(problems))
	if len(bad) < len(secureHosts) {
		return warning(detail, append(help, "The host fetches new versions from github.com, container images from registry-1.docker.io and Windows from www.microsoft.com. The rest works without them.")...)
	}
	return failed(detail, help...)
}

type handshakeError struct{ err error }

func (e *handshakeError) Error() string { return e.err.Error() }
func (e *handshakeError) Unwrap() error { return e.err }

func isTimeout(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout()
}

// clock compares the host's clock with the web server's.
func (r *run) clock() result {
	if r.date.IsZero() {
		return skipped("no web page gave the time")
	}
	diff := r.Now().Sub(r.date).Round(time.Minute)
	if diff.Abs() <= maxClockError {
		return ok("right")
	}
	dir := "fast"
	if diff < 0 {
		dir = "slow"
	}
	return warning(fmt.Sprintf("the host's clock is %s %s", strings.TrimSuffix(diff.Abs().String(), "0s"), dir),
		"Wait a few minutes and test again; the host sets its clock from the internet by itself.",
		"If it stays wrong, something blocks time synchronisation (UDP port 123) on the way out. Set the right time in the host's firmware (BIOS). Certificates and sign-in to Windows need the right time.")
}

// each runs f for all items at the same time and gives the errors in order.
func each[T any](ctx context.Context, items []T, f func(context.Context, T) error) []error {
	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f(ctx, it)
		}()
	}
	wg.Wait()
	return errs
}

// first runs f for all items at the same time and gives the index of the first
// that succeeds, without waiting for the rest to time out, or -1 and the errors.
func first[T any](ctx context.Context, items []T, f func(context.Context, T) error) (int, []error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type done struct {
		i   int
		err error
	}
	ch := make(chan done, len(items))
	for i, it := range items {
		go func() { ch <- done{i, f(ctx, it)} }()
	}
	errs := make([]error, len(items))
	for range items {
		d := <-ch
		if d.err == nil {
			return d.i, nil
		}
		errs[d.i] = d.err
	}
	return -1, errs
}

func errText(errs []error) string {
	var out []string
	for _, e := range errs {
		if e != nil && !slices.Contains(out, e.Error()) {
			out = append(out, e.Error())
		}
	}
	return strings.Join(out, "; ")
}

// ErrNoAddress means that the DNS server answered, but without an address.
var ErrNoAddress = errors.New("no address")

// noAddress is an ErrNoAddress that says what the server answered.
type noAddress string

func (e noAddress) Error() string        { return string(e) }
func (e noAddress) Is(target error) bool { return target == ErrNoAddress }

// Lookup asks a DNS server for a name's IPv4 addresses.
func Lookup(ctx context.Context, server, name string) ([]netip.Addr, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	// UDP can lose a packet; try twice within the time there is.
	var err error
	for range 2 {
		c := &dns.Client{Timeout: 2 * time.Second}
		var in *dns.Msg
		if in, _, err = c.ExchangeContext(ctx, m, net.JoinHostPort(server, "53")); err != nil {
			continue
		}
		if in.Rcode != dns.RcodeSuccess {
			return nil, noAddress(fmt.Sprintf("the DNS server %s answered %s", server, dns.RcodeToString[in.Rcode]))
		}
		var out []netip.Addr
		for _, rr := range in.Answer {
			if a, ok := rr.(*dns.A); ok {
				if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
					out = append(out, ip)
				}
			}
		}
		if len(out) == 0 {
			return nil, noAddress(fmt.Sprintf("the DNS server %s has no address for %s", server, name))
		}
		return out, nil
	}
	return nil, err
}

// neighbour sends a packet to addr, so that the kernel looks it up on the
// card's network, and waits for the answer in the ARP table. Unlike ping it
// also works with routers that do not answer ping.
func neighbour(ctx context.Context, card string, addr netip.Addr) bool {
	for range 15 {
		if c, err := net.Dial("udp4", netip.AddrPortFrom(addr, 9).String()); err == nil {
			_, _ = c.Write([]byte{0})
			_ = c.Close()
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
		if f, err := os.Open("/proc/net/arp"); err == nil {
			found := inARP(f, card, addr)
			_ = f.Close()
			if found {
				return true
			}
		}
	}
	return false
}

// inARP says whether the ARP table has a complete entry for addr on the card.
func inARP(table io.Reader, card string, addr netip.Addr) bool {
	s := bufio.NewScanner(table)
	for s.Scan() {
		// IP address, HW type, Flags, HW address, Mask, Device
		f := strings.Fields(s.Text())
		if len(f) >= 6 && f[0] == addr.String() && f[5] == card && f[2] != "0x0" {
			return true
		}
	}
	return false
}
