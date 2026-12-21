package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/dirclient"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dhcp"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/ntp"
)

// fallbackDNS is used if the host has not got any DNS servers from the
// internet provider (Quad9 and Cloudflare).
var fallbackDNS = []string{"9.9.9.9", "1.1.1.1"}

// addressPlan is the addresses in the new network.
type addressPlan struct {
	Subnet     netip.Prefix
	Router     netip.Addr // the first address, gateway, DNS and NTP
	RangeStart netip.Addr
	RangeEnd   netip.Addr
	// Services are own addresses for the services (id, chatt, valv, vpn, pki,
	// soc, filer, backup, cccp and more), below the DHCP range. The router puts them on the LAN card.
	Services map[serviceName]netip.Addr
}

// serviceName is a service's name in the company's domain (for example
// valv.contoso.se), which also has its own address.
type serviceName string

const (
	svcID      serviceName = "id"
	svcChat    serviceName = "chatt"
	svcVault   serviceName = "valv"
	svcVPN     serviceName = "vpn"
	svcPKI     serviceName = "pki"
	svcSOC     serviceName = "soc"
	svcDeploy  serviceName = "deploy"
	svcAD      serviceName = "ad"
	svcClients serviceName = "klient"
	svcFiles   serviceName = "filer"
	svcBackup  serviceName = "backup"
	svcCCCP    serviceName = "cccp"
	svcGit     serviceName = "git"
	// svcRadius is a name on the router's address, not an own address.
	svcRadius serviceName = "radius"
)

// serviceNames are the services with their own address, in order from .10.
// The order must not change: it gives the addresses.
var serviceNames = []serviceName{svcID, svcChat, svcVault, svcVPN, svcPKI, svcSOC, svcDeploy, svcAD, svcClients, svcFiles, svcBackup, svcCCCP, svcGit}

// planAddresses works out the addresses in subnet. The router gets the first address.
// DHCP hands out .100–.249 in a /24 and the equivalent in larger networks; in
// smaller networks the upper half. The addresses below the DHCP range are for servers.
func planAddresses(s string) (addressPlan, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is4() {
		return addressPlan{}, errors.New("enter an IPv4 network with prefix, for example 10.20.0.0/24")
	}
	if p.Bits() < 16 || p.Bits() > 27 {
		return addressPlan{}, errors.New("the network must be between /16 and /27")
	}
	if !p.Addr().IsPrivate() {
		return addressPlan{}, errors.New("use a private network (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)")
	}
	p = p.Masked()
	hosts := uint32(1)<<(32-p.Bits()) - 2
	start, end := uint32(100), uint32(249)
	if hosts < 250 {
		start, end = hosts/2+1, hosts
	}
	// The services' addresses must not end up in the DHCP range in small networks.
	if first := uint32(10 + len(serviceNames)); start < first {
		start = first
	}
	base := p.Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	at := func(off uint32) netip.Addr {
		v := n + off
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	ap := addressPlan{Subnet: p, Router: at(1), RangeStart: at(start), RangeEnd: at(end), Services: map[serviceName]netip.Addr{}}
	for i, n := range serviceNames {
		ap.Services[n] = at(uint32(10 + i))
	}
	return ap, nil
}

// site is what the steps for the network services need to know.
type site struct {
	Company string
	Domain  string
	Addr    addressPlan
	WAN     string
	LAN     string

	// Host is the host the step deploys on: the router, or the host that
	// foretaget.yaml places the step's service on (ADR 0024).
	Host   string // the host's name
	HostIP string // the address the conductor reaches the host on
	Info   agentapi.HostInfo
	Client *agentapi.Client
	// RouterHost and RouterIP are the router, the first paired host, where
	// the directory and the other network services run.
	RouterHost string
	RouterIP   string
}

// answer fetches a saved answer. The steps depend on the steps that asked the
// question, so the answer always exists.
func answer(ctx context.Context, sc *plan.StepContext, id string) (string, error) {
	return sc.Ask(ctx, plan.Question{ID: id, Prompt: id})
}

// site gathers answers and the host's details. WAN and LAN are empty before
// the router step has asked for them.
func (env *Env) site(ctx context.Context, sc *plan.StepContext, withPorts bool) (*site, error) {
	return env.siteWith(ctx, func(id string) (string, error) { return answer(ctx, sc, id) }, withPorts, env.placedHost(ctx, sc.StepID()))
}

// savedSite is site outside the plan, for example for the GUI's pages, with
// the answers that are saved.
func (env *Env) savedSite(ctx context.Context, withPorts bool) (*site, error) {
	answers := map[string]string{}
	if env.Answers != nil {
		answers = env.Answers()
	}
	return env.siteWith(ctx, func(id string) (string, error) {
		if v, ok := answers[id]; ok {
			return v, nil
		}
		return "", fmt.Errorf("the plan has not got that far (%s is missing)", id)
	}, withPorts, "")
}

// siteWith gathers the site. host is the host the step deploys on; empty
// means the router.
func (env *Env) siteWith(ctx context.Context, get func(id string) (string, error), withPorts bool, host string) (*site, error) {
	s := &site{}
	var err error
	if s.Company, err = get("foretag.namn"); err != nil {
		return nil, err
	}
	if s.Domain, err = get("foretag.doman"); err != nil {
		return nil, err
	}
	s.Domain = strings.ToLower(strings.TrimSpace(s.Domain))
	subnet, err := get("natverk.subnat")
	if err != nil {
		return nil, err
	}
	if s.Addr, err = planAddresses(subnet); err != nil {
		return nil, err
	}
	// The services run on the first paired host, which is also the router,
	// unless foretaget.yaml places them on another host.
	h, ok := env.Hosts.Primary()
	if !ok {
		return nil, errors.New("no host is paired")
	}
	s.RouterHost = h.Name
	if s.RouterIP, _, err = net.SplitHostPort(h.APIAddr); err != nil {
		return nil, err
	}
	if host != "" && host != h.Name {
		if h, ok = env.Hosts.Get(host); !ok {
			return nil, fmt.Errorf("foretaget.yaml places the service on the host %s, which is not paired. Pair it on the Computers page or change varder in the file", host)
		}
	}
	s.Host = h.Name
	if s.HostIP, _, err = net.SplitHostPort(h.APIAddr); err != nil {
		return nil, err
	}
	if s.Client, err = env.Hosts.Client(s.Host); err != nil {
		return nil, err
	}
	if s.Info, err = s.Client.Info(ctx); err != nil {
		return nil, fmt.Errorf("could not reach the host %s: %w", s.Host, err)
	}
	if withPorts {
		if s.LAN, err = get("natverk.lan"); err != nil {
			return nil, err
		}
		if s.WAN, err = get("natverk.wan"); err != nil {
			return nil, err
		}
		s.LAN, s.WAN = nameOf(s.LAN), nameOf(s.WAN)
	}
	return s, nil
}

// interfaceLabel shows a card for the technician.
func interfaceLabel(i agentapi.Interface) string {
	l := i.Name
	if len(i.Addresses) > 0 {
		l += " (" + strings.Join(i.Addresses, ", ") + ")"
	}
	if i.DefaultRoute {
		l += " – has a route to the internet"
	}
	return l
}

// guessPorts suggests LAN (the card the conductor reaches the host on) and WAN
// (the card with the default route, otherwise the first of the others).
func guessPorts(ifs []agentapi.Interface, hostIP string) (lan, wan string) {
	ip, _ := netip.ParseAddr(hostIP)
	for _, i := range ifs {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr() == ip {
				lan = i.Name
			}
		}
	}
	for _, i := range ifs {
		if i.Name != lan && i.DefaultRoute {
			wan = i.Name
		}
	}
	for _, i := range ifs {
		if wan == "" && i.Name != lan {
			wan = i.Name
		}
	}
	if lan == "" {
		for _, i := range ifs {
			if i.Name != wan {
				lan = i.Name
				break
			}
		}
	}
	return lan, wan
}

// hostPort is the card that has the address hostIP, if any.
func hostPort(ifs []agentapi.Interface, hostIP string) string {
	ip, _ := netip.ParseAddr(hostIP)
	for _, i := range ifs {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr() == ip {
				return i.Name
			}
		}
	}
	return ""
}

func nameOf(label string) string { return strings.Fields(label)[0] }

// router asks for WAN and LAN and starts the firewall.
func (env *Env) router(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, false)
	if err != nil {
		return err
	}
	if len(s.Info.Interfaces) < 2 {
		return fmt.Errorf("the host %s has %d network cards but the router needs two: one to the internet (WAN) and one to the company network (LAN)", s.Host, len(s.Info.Interfaces))
	}
	lanGuess, wanGuess := guessPorts(s.Info.Interfaces, s.HostIP)
	var labels []string
	var lanDef, wanDef string
	for _, i := range s.Info.Interfaces {
		l := interfaceLabel(i)
		labels = append(labels, l)
		if i.Name == lanGuess {
			lanDef = l
		}
		if i.Name == wanGuess {
			wanDef = l
		}
	}
	lan, err := sc.Ask(ctx, plan.Question{
		ID:      "natverk.lan",
		Prompt:  fmt.Sprintf("Which network card on %s goes to the company's new network (LAN)?", s.Host),
		Help:    "The computers in the new network connect here and get addresses via DHCP. Usually the card the conductor is connected to.",
		Choices: labels,
		Default: lanDef,
	})
	if err != nil {
		return err
	}
	lanName := nameOf(lan)
	wan, err := sc.Ask(ctx, plan.Question{
		ID:      "natverk.wan",
		Prompt:  fmt.Sprintf("Which network card on %s goes to the internet (WAN)?", s.Host),
		Help:    "Everything that comes in on this card is stopped by the firewall.",
		Choices: labels,
		Default: wanDef,
		Validate: func(v string) error {
			if nameOf(v) == lanName {
				return errors.New("WAN and LAN must be different cards")
			}
			// The card the conductor reaches the host on is on the company network.
			if nameOf(v) == hostPort(s.Info.Interfaces, s.HostIP) {
				return fmt.Errorf("the conductor reaches the host at %s through this card, so it goes to the company network and not to the internet. Choose another card, or change the LAN answer under Answered questions", s.HostIP)
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	cfg := firewall.Config{WAN: nameOf(wan), LAN: lanName,
		LANAddress: netip.PrefixFrom(s.Addr.Router, s.Addr.Subnet.Bits()).String(),
		// The VPN (WireGuard) is the only thing reached from the internet.
		OpenPorts: []firewall.Port{{Proto: "udp", Port: vpnPort}}}
	// Own openings from foretaget.yaml (ADR 0022).
	if f := env.desired(ctx); f != nil {
		for _, p := range f.Brandvagg.Oppna {
			cfg.OpenPorts = append(cfg.OpenPorts, firewall.Port{Proto: p.Proto, Port: uint16(p.Port)}) // 1–65535 enligt schemat
		}
	}
	// The addresses of services that foretaget.yaml places on other hosts move
	// there (ADR 0024). The other hosts let go of theirs first.
	cfg.ServiceAddresses, cfg.ReleaseAddresses = env.routerAddresses(ctx, s)
	if err := env.syncAddresses(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(0.3, fmt.Sprintf("starting the firewall: %s to the internet, %s (%s) to the company network", cfg.WAN, cfg.LAN, cfg.LANAddress))
	return env.deploy(ctx, sc, s, agentapi.Workload{
		Name: "brandvagg", Service: "firewall",
		HostNetwork: true, IPForward: true, Capabilities: []string{"NET_ADMIN"},
		// The router does not accept anything itself; the VPN opens its port.
		Inbound: &agentapi.Inbound{},
		Files:   map[string]string{"config.json": mustJSON(cfg)},
	})
}

func (env *Env) dns(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	r := s.Addr.Router.String()
	upstream := s.Info.Nameservers
	if len(upstream) == 0 {
		upstream = fallbackDNS
	}
	var fwd []string
	for _, u := range upstream {
		fwd = append(fwd, net.JoinHostPort(u, "53"))
	}
	cfg := dns.Config{
		Listen: net.JoinHostPort(r, "53"),
		Zones: []dns.Zone{{Name: s.Domain, Records: []dns.Record{
			{Name: "gw", Type: "A", Value: r},
			{Name: "dns", Type: "A", Value: r},
			{Name: "ntp", Type: "A", Value: r},
			{Name: "ldap", Type: "A", Value: r},
			{Name: "radius", Type: "A", Value: r},
			{Name: s.Host, Type: "A", Value: r},
			{Name: "_ldap._tcp", Type: "SRV", Value: "0 5 389 ldap." + s.Domain + "."},
			{Name: "_ldaps._tcp", Type: "SRV", Value: "0 5 636 ldap." + s.Domain + "."},
			{Name: "_ntp._udp", Type: "SRV", Value: "0 5 123 ntp." + s.Domain + "."},
		}}},
		Forwarders:   fwd,
		ForwardZones: env.windowsForwardZones(s),
	}
	for _, n := range serviceNames {
		cfg.Zones[0].Records = append(cfg.Zones[0].Records, dns.Record{Name: string(n), Type: "A", Value: s.Addr.Services[n].String()})
	}
	// Microsoft 365 (option): the same records as in the public DNS, so that
	// e-mail, Teams and Windows join work from inside.
	for _, r := range env.m365Records() {
		cfg.Zones[0].Records = append(cfg.Zones[0].Records, dns.Record{Name: r.Name + ".", Type: r.Type, Value: r.Value, TTL: uint32(max(r.TTL, 0))})
	}
	// The export package (option): the company's own records from the old DNS,
	// except those that pointed into the old network.
	carry, _ := exportDNS(env.Export.get(), s.Domain)
	if n := addExportRecords(&cfg.Zones[0], carry); n > 0 {
		sc.Log.Info("DNS records from the export package", "count", n)
	}
	// Own records from foretaget.yaml (ADR 0022).
	if f := env.desired(ctx); f != nil {
		for _, p := range f.DNS.Poster {
			cfg.Zones[0].Records = append(cfg.Zones[0].Records, dns.Record{Name: p.Namn, Type: p.Typ, Value: p.Varde, TTL: uint32(max(p.TTL, 0))})
		}
	}
	sc.Progress(0.3, fmt.Sprintf("starting DNS for %s on %s, internet queries are forwarded to %s", s.Domain, r, strings.Join(upstream, ", ")))
	return env.deploy(ctx, sc, s, agentapi.Workload{
		Name: "dns", Service: "dns", HostNetwork: true,
		Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.TCP(53), agentapi.UDP(53))},
		Files:   map[string]string{"config.json": mustJSON(cfg)},
	})
}

func (env *Env) ntp(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	cfg := ntp.Config{Listen: net.JoinHostPort(s.Addr.Router.String(), "123")}
	sc.Progress(0.3, "starting the time server on "+s.Addr.Router.String())
	return env.deploy(ctx, sc, s, agentapi.Workload{
		Name: "ntp", Service: "ntp", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: agentapi.UDP(123)},
		Files: map[string]string{"config.json": mustJSON(cfg)},
	})
}

func (env *Env) dhcp(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	r := s.Addr.Router.String()
	cfg := dhcp.Config{
		Interface:  s.LAN,
		ServerIP:   r,
		Subnet:     s.Addr.Subnet.String(),
		RangeStart: s.Addr.RangeStart.String(),
		RangeEnd:   s.Addr.RangeEnd.String(),
		Router:     r,
		DNS:        []string{r},
		NTP:        []string{r},
		Domain:     s.Domain,
		NetBoot:    env.windowsNetBoot(s),
	}
	sc.Progress(0.3, fmt.Sprintf("starting DHCP on %s: handing out %s–%s", s.LAN, cfg.RangeStart, cfg.RangeEnd))
	return env.deploy(ctx, sc, s, agentapi.Workload{
		Name: "dhcp", Service: "dhcp", HostNetwork: true, Data: true, Capabilities: []string{"NET_RAW"},
		Inbound: &agentapi.Inbound{Ports: agentapi.UDP(67)},
		Files:   map[string]string{"config.json": mustJSON(cfg)},
	})
}

// ldapAdminPort is the directory's admin API.
const ldapAdminPort = "7389"

func (env *Env) ldap(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(1, "the directory is running, add users under Users")
	return nil
}

// deployLDAP starts (or restarts) the directory with the service accounts
// that exist and waits for the admin API.
func (env *Env) deployLDAP(ctx context.Context, sc *plan.StepContext, s *site) error {
	// The certificate is issued by the conductor's CA, which is also the only CA
	// the admin API trusts for client certificates. It is saved so the directory
	// is not restarted needlessly when the step runs again.
	crt, key, err := env.internalCert("ldap", []string{"ldap." + s.Domain, s.Host, s.Host + "." + s.Domain, s.Addr.Router.String(), s.HostIP})
	if err != nil {
		return err
	}
	cfg := ldap.Config{Domain: s.Domain, SyncClients: env.ldapSyncClients()}
	cfg.Listen, cfg.ListenTLS = env.ldapListen(s)
	if h := env.Secrets.value("ldap.idp.hash"); h != "" {
		cfg.ServiceAccounts = append(cfg.ServiceAccounts, ldap.ServiceAccount{Name: "idp", PasswordHash: h})
	}
	sc.Progress(0.2, "starting the directory for "+ldap.BaseDN(s.Domain))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "ldap", Service: "ldap", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: agentapi.TCP(389, 636, 7389)},
		Files:   withTLS(map[string]string{"config.json": mustJSON(cfg)}, crt, key, env.hostsCAPEM()),
	}); err != nil {
		return err
	}
	url := "https://" + net.JoinHostPort(s.HostIP, ldapAdminPort)
	sc.Progress(0.6, "waiting for the directory admin API on "+url)
	client := dirclient.New(url, env.Hosts.ClientTLS())
	if err := waitFor(ctx, time.Minute, func() error { _, err := client.Users(ctx); return err }); err != nil {
		return withLog(ctx, s.Client, "ldap", fmt.Errorf("the directory is not responding: %w", err))
	}
	return env.Katalog.SetAdminURL(url)
}

// internalCert gives a certificate from the conductor's CA, saved among the
// secrets.
func (env *Env) internalCert(name string, names []string) (string, string, error) {
	if c, k := env.Secrets.value(name+".crt"), env.Secrets.value(name+".key"); c != "" && k != "" {
		return c, k, nil
	}
	c, err := env.Hosts.CA().IssueKeyPair(names[0], pki.Server, names, 2*365*24*time.Hour)
	if err != nil {
		return "", "", err
	}
	k, err := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return "", "", err
	}
	return env.storePair(name, string(pki.EncodeCert(c.Leaf)), string(k))
}

// storePair saves a certificate and its key.
func (env *Env) storePair(name, crt, key string) (string, string, error) {
	if _, err := env.Secrets.set(name+".key", key); err != nil {
		return "", "", err
	}
	if _, err := env.Secrets.set(name+".crt", crt); err != nil {
		return "", "", err
	}
	return crt, key, nil
}

// waitFor calls f until it succeeds or the time has run out.
func waitFor(ctx context.Context, d time.Duration, f func() error) error {
	deadline := time.Now().Add(d)
	for {
		err := f()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// summary is the last step: it summarises what has been built.
func (env *Env) summary(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("The network %s is ready. Connect computers to %s on %s: they get addresses via DHCP (%s–%s), gateway and DNS %s, domain %s.",
		s.Addr.Subnet, s.LAN, s.Host, s.Addr.RangeStart, s.Addr.RangeEnd, s.Addr.Router, s.Domain))
	return nil
}

// deploy starts a workload and checks that it keeps running.
func (env *Env) deploy(ctx context.Context, sc *plan.StepContext, s *site, w agentapi.Workload) error {
	if err := env.deployOnly(ctx, sc, s, w); err != nil {
		return err
	}
	sc.Progress(1, w.Name+" running on "+s.Host)
	return nil
}

// deployCheckInterval is how often deployOnly checks that a new workload keeps running.
var deployCheckInterval = 2 * time.Second

func (env *Env) deployOnly(ctx context.Context, sc *plan.StepContext, s *site, w agentapi.Workload) error {
	w.Kind = agentapi.Container
	// A service that foretaget.yaml has moved here is backed up and stopped
	// on its old host first, and its data restored here (ADR 0024).
	moved, err := env.moveHere(ctx, sc, s, w)
	if err != nil {
		return err
	}
	if moved != nil || (s.RouterHost != "" && s.Host != s.RouterHost) {
		if err := env.syncAddresses(ctx, sc, s); err != nil {
			return err
		}
	}
	if err := env.restoreMoveBefore(ctx, sc, s, w, moved); err != nil {
		return err
	}
	if err := env.restoreBeforeDeploy(ctx, sc, s, w); err != nil {
		return err
	}
	st, err := s.Client.Apply(ctx, w)
	if err != nil {
		return err
	}
	// A service with an error in the configuration exits right away and is
	// restarted by Podman, so check for a while that it has neither stopped nor restarted.
	sc.Progress(0.5, w.Name+" started, checking that it keeps running")
	first := st.Restarts
	for range 4 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(deployCheckInterval):
		}
		if st, err = s.Client.Get(ctx, w.Name); err != nil {
			return err
		}
		if st.State != agentapi.Running || st.Restarts > first {
			return withLog(ctx, s.Client, w.Name, fmt.Errorf("%s does not start", w.Name))
		}
	}
	if err := env.recordDeployed(s, w.Name); err != nil {
		return err
	}
	if err := env.restoreMoveAfter(ctx, sc, s, w, moved); err != nil {
		return err
	}
	return env.restoreAfterDeploy(ctx, sc, s, w)
}

// failLogLines is how many log lines a failed step shows.
const failLogLines = 25

// withLog adds the workload's latest log lines to the error, so the
// technician sees why the service does not start directly in the step's error in the GUI.
// The whole log is on the Computers page.
func withLog(ctx context.Context, c *agentapi.Client, name string, err error) error {
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	text, lerr := c.Logs(lctx, name, failLogLines)
	text = strings.TrimSpace(text)
	if lerr != nil || text == "" {
		return fmt.Errorf("%w. The log for %s is on the Computers page", err, name)
	}
	return fmt.Errorf("%w. Last lines of the log for %s:\n%s", err, name, text)
}

// withTLS adds a service's certificate (tls.crt, tls.key) and, when ca is
// not empty, the CA it trusts (ca.crt) to its files.
func withTLS(files map[string]string, crt, key, ca string) map[string]string {
	files["tls.crt"], files["tls.key"] = crt, key
	if ca != "" {
		files["ca.crt"] = ca
	}
	return files
}

// hostsCAPEM is the CA the conductor and the host agents use among themselves,
// which the services trust for the conductor's calls.
func (env *Env) hostsCAPEM() string { return string(pki.EncodeCert(env.Hosts.CA().Cert)) }

// waitHealthy waits until url answers 200 OK through the company's CA.
// Otherwise it fails with the workload's latest log lines, where what is
// the service's name for the technician.
func (env *Env) waitHealthy(ctx context.Context, s *site, workload, what, url string, limit time.Duration) (*http.Client, error) {
	hc, err := env.companyClient(s)
	if err != nil {
		return nil, err
	}
	if err := waitFor(ctx, limit, func() error {
		resp, err := hc.Get(url)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}); err != nil {
		return nil, withLog(ctx, s.Client, workload, fmt.Errorf("%s is not responding: %w", what, err))
	}
	return hc, nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}
