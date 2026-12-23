package main

// The Network page (ADR 0034): a map of the installed environment, from the
// internet through the router to the hosts and their services, with the
// address of each part and whether the conductor reaches it right now.
// Everything is read anew each time, since addresses can be changed.

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/nettest"
	"github.com/clbi/emergencycompany/internal/services/mail"
	"github.com/clbi/emergencycompany/internal/services/ntp"
)

const (
	// mapHostTimeout is for asking a host what runs on it, and mapProbeTimeout
	// for trying one address. Everything is tried at the same time.
	mapHostTimeout  = 4 * time.Second
	mapProbeTimeout = 3 * time.Second
	// mapClientsTimeout is for client management's list of computers.
	mapClientsTimeout = 5 * time.Second
)

// reachState is whether a part of the network can be reached.
type reachState string

const (
	reachOK      reachState = "ok"
	reachWarning reachState = "warning" // answers, but something is wrong
	reachFailed  reachState = "failed"
	reachUnknown reachState = "unknown" // cannot be tested, or not yet
)

// reach is the state with what was seen.
type reach struct {
	State  reachState `json:"state"`
	Detail string     `json:"detail,omitempty"`
}

// mapService is a service, app or virtual computer on a host.
type mapService struct {
	Name     string `json:"name"`
	Workload string `json:"workload"`
	// Addr is the address and Port what was tried on it, for example "tcp 443".
	Addr string `json:"addr,omitempty"`
	Port string `json:"port,omitempty"`
	// DNS is the name in the company's domain, and URL the web page, if any.
	DNS string `json:"dns,omitempty"`
	URL string `json:"url,omitempty"`
	App bool   `json:"app,omitempty"`
	reach
	// try finds out reach, when it is not known already.
	try func() reach
}

// mapCard is a network card on a host.
type mapCard struct {
	Name      string   `json:"name"`
	Use       string   `json:"use,omitempty"` // "internet" or "company network"
	Addresses []string `json:"addresses"`
	NoCable   bool     `json:"noCable,omitempty"`
}

// mapHost is a paired host.
type mapHost struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Router bool   `json:"router,omitempty"`
	// Conductor means that the conductor runs on the same machine (ADR 0023).
	Conductor bool         `json:"conductor,omitempty"`
	Cards     []mapCard    `json:"cards"`
	Services  []mapService `json:"services"`
	reach
}

// mapRouter is the router: the way between the internet and the company network.
type mapRouter struct {
	Host    string `json:"host"`
	WANCard string `json:"wanCard,omitempty"`
	WAN     string `json:"wan,omitempty"`
	LANCard string `json:"lanCard,omitempty"`
	LAN     string `json:"lan,omitempty"`
	reach
}

// mapNetwork is the company network.
type mapNetwork struct {
	Subnet    string `json:"subnet"`
	DHCPStart string `json:"dhcpStart"`
	DHCPEnd   string `json:"dhcpEnd"`
	Domain    string `json:"domain,omitempty"`
}

// mapComputer is a computer in client management. It says itself when it was
// last there; the conductor does not try it.
type mapComputer struct {
	Name      string    `json:"name"`
	Addresses []string  `json:"addresses"`
	LastSeen  time.Time `json:"lastSeen,omitzero"`
}

// mapMachine is a machine without services: the conductor, or a host that is
// not paired.
type mapMachine struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	reach
}

// networkMap is everything the map shows.
type networkMap struct {
	Checked   time.Time   `json:"checked"`
	Internet  reach       `json:"internet"`
	Router    *mapRouter  `json:"router,omitempty"`
	Network   *mapNetwork `json:"network,omitempty"`
	Conductor mapMachine  `json:"conductor"`
	Hosts     []mapHost   `json:"hosts"`
	// Unpaired are hosts that announce themselves but are not paired.
	Unpaired  []mapMachine  `json:"unpaired"`
	Computers []mapComputer `json:"computers"`
	// ComputersNote says why the computers cannot be shown.
	ComputersNote string `json:"computersNote,omitempty"`
	// Warning is what is wrong with the machines' addresses as such.
	Warning string `json:"warning,omitempty"`
}

// mapProbe is how the conductor tries the addresses. Tests replace it.
type mapProbe struct {
	*lanProbe
	tls func(ctx context.Context, addr string, c *tls.Config) error
	ntp func(ctx context.Context, addr string) error
	app func(ctx context.Context, hostIP, domain string, a company.App) error
	// own asks as the programs on the conductor's machine do.
	own func(ctx context.Context, name string) ([]netip.Addr, error)
}

func newMapProbe(env *Env) *mapProbe {
	return &mapProbe{lanProbe: newLANProbe(), tls: probeTLS, app: env.askApp,
		own: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", name+".")
		},
		ntp: func(ctx context.Context, addr string) error { _, err := ntp.Query(ctx, addr); return err }}
}

// probeTLS makes a whole TLS handshake and closes the connection in order. A
// connection that is only opened and closed would show as an error in the
// service's log every time.
func probeTLS(ctx context.Context, addr string, c *tls.Config) error {
	conn, err := (&tls.Dialer{Config: c}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.(*tls.Conn).CloseWrite(); err != nil {
		return nil // it did answer
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
	return nil
}

// How a service is tried.
const (
	tryTLS  = "tls"
	tryTCP  = "tcp"
	tryDNS  = "dns"
	tryNTP  = "ntp"
	tryNone = "" // only the host's word that it runs
)

// shownService is a built-in service on the map.
type shownService struct {
	name string
	step string // the plan step that deploys it
	// workloads run the service. The first one is what answers.
	workloads []string
	// service is its own address and name. Empty means the router's address.
	service conductor.ServiceName
	// dns is the name when service is empty.
	dns  string
	try  string
	port int
	// udp is the port of a service that cannot be tried.
	udp int
	web bool
}

// shownServices are the built-in services, in the order they are shown. The
// firewall is not among them: it is the router itself. A workload that is
// neither here nor an app is shown under its own name without an address.
var shownServices = []shownService{
	{name: "DNS", step: "dns", workloads: []string{"dns"}, dns: "dns", try: tryDNS, port: 53},
	{name: "DHCP", step: "dhcp", workloads: []string{"dhcp"}, udp: 67},
	{name: "Time server (NTP)", step: "ntp", workloads: []string{"ntp"}, dns: "ntp", try: tryNTP, port: 123},
	{name: "Directory (LDAP)", step: "ldap", workloads: []string{"ldap"}, dns: "ldap", try: tryTCP, port: 389},
	{name: "Wi-Fi sign-in (RADIUS)", step: "radius", workloads: []string{"radius"}, dns: "radius", udp: 1812},
	{name: "Web application firewall", step: wafStepID, workloads: []string{wafWorkload}, service: conductor.SvcWAF, try: tryTLS, port: 9180},
	{name: "Sign-in service", step: "idp", workloads: []string{"idp"}, service: conductor.SvcID, try: tryTLS, port: 443, web: true},
	{name: "Chat", step: "chatt", workloads: []string{"mattermost", "mattermost-db"}, service: conductor.SvcChat, try: tryTLS, port: 443, web: true},
	{name: "Vault", step: "valv", workloads: []string{"valv"}, service: conductor.SvcVault, try: tryTLS, port: 443, web: true},
	{name: "VPN", step: "vpn", workloads: []string{"vpn"}, service: conductor.SvcVPN, try: tryTLS, port: 443, web: true},
	{name: "Certificates (PKI)", step: "pki", workloads: []string{"pki"}, service: conductor.SvcPKI, try: tryTLS, port: 443},
	{name: "Logs and alerts (socd)", step: "socd", workloads: []string{"socd"}, service: conductor.SvcSOC, try: tryTLS, port: 443, web: true},
	{name: "Intranet", step: "intranet", workloads: []string{"intranet"}, service: conductor.SvcIntranet, try: tryTLS, port: 443, web: true},
	{name: "Email", step: "mail", workloads: []string{mail.WebWorkload, mail.ServerWorkload, mail.RoundcubeWorkload}, service: conductor.SvcMail, try: tryTLS, port: 443, web: true},
	{name: "File server", step: "filserver", workloads: []string{"filserver"}, service: conductor.SvcFiles, try: tryTCP, port: 445},
	{name: "Backup store", step: "backuplager", workloads: []string{"backuplager"}, service: conductor.SvcBackup, try: tryTLS, port: 443},
	{name: "Compliance (CCCP)", step: "cccp", workloads: []string{"cccp", cccpDB}, service: conductor.SvcCCCP, try: tryTLS, port: 443, web: true},
	{name: "Git server", step: "git", workloads: []string{"git"}, service: conductor.SvcGit, try: tryTLS, port: 443, web: true},
	{name: "Client management", step: "klienthantering", workloads: []string{"klient"}, service: conductor.SvcClients, try: tryTLS, port: 443},
	{name: "Windows domain (Samba AD)", step: "sambaad", workloads: []string{"sambaad"}, service: conductor.SvcAD, try: tryTCP, port: 389},
	{name: "Windows network installation", step: "windeploy", workloads: []string{"windeploy"}, service: conductor.SvcDeploy, try: tryTCP, port: 80},
	{name: "Receiver for collected packages", step: "intake", workloads: []string{intakeWorkload}},
}

// quietWorkloads hold up something else on the map.
var quietWorkloads = []string{"brandvagg", addressesWorkload, appProxyWorkload}

// hostAnswer is what a host says about itself.
type hostAnswer struct {
	host      hosts.Host
	ip        string
	info      agentapi.HostInfo
	workloads map[string]agentapi.WorkloadStatus
	err       error // the host does not answer
	listErr   error // it answers, but not with its workloads
}

func inParallel(wg *sync.WaitGroup, f func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		f()
	}()
}

func (env *Env) askHosts(ctx context.Context) []hostAnswer {
	hs := env.Hosts.List()
	out := make([]hostAnswer, len(hs))
	var wg sync.WaitGroup
	for i, h := range hs {
		out[i].host = h
		out[i].ip, _, _ = net.SplitHostPort(h.APIAddr)
		inParallel(&wg, func() {
			a := &out[i]
			c, err := env.Hosts.Client(h.Name)
			if err != nil {
				a.err = err
				return
			}
			hctx, cancel := context.WithTimeout(ctx, mapHostTimeout)
			defer cancel()
			if a.info, a.err = c.Info(hctx); a.err != nil {
				return
			}
			list, err := c.List(hctx)
			if err != nil {
				a.listErr = err
				return
			}
			a.workloads = map[string]agentapi.WorkloadStatus{}
			for _, w := range list {
				a.workloads[w.Name] = w
			}
		})
	}
	wg.Wait()
	return out
}

// mapView gathers the map.
func (env *Env) mapView(ctx context.Context, p *mapProbe) networkMap {
	v := networkMap{Hosts: []mapHost{}, Unpaired: []mapMachine{}, Computers: []mapComputer{},
		Conductor: mapMachine{Name: "Conductor", Addresses: []string{}, reach: reach{State: reachOK}}}
	domain := strings.ToLower(strings.TrimSpace(env.savedAnswer(conductor.QDomain)))
	var plan *conductor.AddressPlan
	if ap, err := conductor.PlanAddresses(env.savedAnswer(conductor.QSubnet)); err == nil {
		plan = &ap
		v.Network = &mapNetwork{Subnet: ap.Subnet.String(), DHCPStart: ap.RangeStart.String(), DHCPEnd: ap.RangeEnd.String(), Domain: domain}
		d, h := env.installedAddrs()
		if err := checkSubnet(ap.Subnet.String(), d, h); err != nil {
			v.Warning = err.Error()
		}
	}
	if env.LocalAddrs != nil {
		for _, a := range env.LocalAddrs() {
			v.Conductor.Addresses = append(v.Conductor.Addresses, a.Addr().String())
		}
	}

	var wg sync.WaitGroup
	inParallel(&wg, func() { v.Computers, v.ComputersNote = env.mapComputers(ctx) })
	answers := env.askHosts(ctx)
	if len(answers) > 0 {
		v.Router = env.mapRouter(answers[0], plan)
	}
	inParallel(&wg, func() { v.Conductor.reach = env.mapOwnNames(ctx, p, plan, domain) })
	inParallel(&wg, func() { v.Internet = env.mapInternet(ctx, p, answers, v.Router) })

	v.Hosts = env.mapHosts(ctx, p, answers, v.Router, plan, domain)
	// The lists have their final size, so each attempt writes in its own place.
	for i := range v.Hosts {
		for j := range v.Hosts[i].Services {
			s := &v.Hosts[i].Services[j]
			if s.try != nil {
				inParallel(&wg, func() { s.reach = s.try() })
			}
		}
	}
	wg.Wait()

	if env.Discovery != nil {
		for _, f := range env.Discovery.Hosts(15 * time.Second) {
			if _, paired := env.Hosts.Get(f.Hostname); paired {
				continue
			}
			ip, _, _ := net.SplitHostPort(f.Addr)
			v.Unpaired = append(v.Unpaired, mapMachine{Name: f.Hostname, Addresses: []string{ip},
				reach: reach{reachUnknown, "announces itself on the network but is not paired. Pair it on the Computers page"}})
		}
		slices.SortFunc(v.Unpaired, func(a, b mapMachine) int { return cmp.Compare(a.Name, b.Name) })
	}
	v.Checked = time.Now().UTC()
	return v
}

// mapComputers are the computers in client management, or why they are not shown.
func (env *Env) mapComputers(ctx context.Context) ([]mapComputer, string) {
	out := []mapComputer{}
	if !env.stepDone("klienthantering") {
		return out, "The computers show up here when the step Windows: client management is done."
	}
	ctx, cancel := context.WithTimeout(ctx, mapClientsTimeout)
	defer cancel()
	list, err := env.clients(ctx)
	if err != nil {
		return out, err.Error()
	}
	for _, c := range list {
		if c.Revoked {
			continue
		}
		out = append(out, mapComputer{Name: c.Hostname, Addresses: clientAddresses(c), LastSeen: c.LastSeen})
	}
	return out, ""
}

func clientAddresses(c clientapi.Client) []string {
	if c.Report == nil || c.Report.Addresses == nil {
		return []string{}
	}
	return c.Report.Addresses
}

// mapRouter is the router on the first host. The cards are the ones answered
// in the plan, or the ones it would suggest.
func (env *Env) mapRouter(a hostAnswer, plan *conductor.AddressPlan) *mapRouter {
	r := &mapRouter{Host: a.host.Name}
	r.LANCard, r.WANCard = guessPorts(a.info.Interfaces, a.ip)
	if n := env.savedAnswer(conductor.QLAN); n != "" {
		r.LANCard = nameOf(n)
	}
	if n := env.savedAnswer(conductor.QWAN); n != "" {
		r.WANCard = nameOf(n)
	}
	done := env.stepDone("router") && plan != nil
	if done {
		r.LAN = plan.Router.String()
	}
	if c := cardNamed(a.info.Interfaces, r.WANCard); c != nil && len(c.Addresses) > 0 {
		r.WAN, _, _ = strings.Cut(c.Addresses[0], "/")
	}
	lan := cardNamed(a.info.Interfaces, r.LANCard)
	fw := a.workloads["brandvagg"]
	switch {
	case a.err != nil:
		r.reach = reach{reachFailed, "the host " + a.host.Name + " does not answer, so nothing can be said about the router"}
	case !done:
		r.reach = reach{reachUnknown, "the router is not set up yet; see the step Firewall and router on the Plan page"}
	case a.listErr != nil:
		r.reach = reach{reachUnknown, "the host does not say whether the firewall is running: " + a.listErr.Error()}
	case fw.State != agentapi.Running:
		r.reach = reach{reachFailed, "the firewall is " + string(cmp.Or(fw.State, agentapi.Missing)) + ". Restarting the host starts it again"}
	case lan == nil:
		r.reach = reach{reachFailed, "the network card " + r.LANCard + " to the company network is gone"}
	case lan.NoCable:
		r.reach = reach{reachFailed, "no cable in the network card " + r.LANCard + " to the company network, or nothing is switched on at the other end"}
	case !hasAddress(*lan, r.LAN):
		r.reach = reach{reachFailed, "the network card " + r.LANCard + " does not have the router's address " + r.LAN}
	default:
		r.reach = reach{reachOK, "the firewall is running"}
	}
	return r
}

func cardNamed(ifs []agentapi.Interface, name string) *agentapi.Interface {
	for i := range ifs {
		if ifs[i].Name == name {
			return &ifs[i]
		}
	}
	return nil
}

func hasAddress(c agentapi.Interface, addr string) bool {
	return slices.ContainsFunc(c.Addresses, func(a string) bool {
		ip, _, _ := strings.Cut(a, "/")
		return ip == addr
	})
}

// mapInternet tries the internet the way the conductor gets there: straight
// out when it is on the router, otherwise through it. The Internet page has
// the whole test.
func (env *Env) mapInternet(ctx context.Context, p *mapProbe, answers []hostAnswer, r *mapRouter) reach {
	const page = ". The Internet page tests the way out step by step"
	if r == nil {
		return reach{reachUnknown, "the internet is reached through the host, which is not paired yet"}
	}
	if a := answers[0]; a.err == nil {
		c := cardNamed(a.info.Interfaces, r.WANCard)
		switch {
		case c == nil:
			return reach{reachFailed, "the host " + r.Host + " has no network card to the internet"}
		case c.NoCable:
			return reach{reachFailed, "no cable in the network card " + r.WANCard + " to the internet, or nothing is switched on at the other end"}
		case len(c.Addresses) == 0:
			return reach{reachFailed, "the network card " + r.WANCard + " has no address from the internet provider" + page}
		}
	}
	if env.SameMachine == nil {
		if !env.stepDone("router") {
			return reach{reachUnknown, "the conductor cannot try it until the router is set up" + page}
		}
		if len(p.routes()) == 0 {
			return reach{reachUnknown, "the conductor has no gateway, so it cannot try the internet" + page}
		}
	}
	if err := p.internet(ctx); err != nil {
		return reach{reachFailed, "nothing on the internet answers the conductor: " + err.Error() + page}
	}
	return reach{reachOK, "answers"}
}

// mapHosts are the hosts with what runs on them. The services are tried later.
func (env *Env) mapHosts(ctx context.Context, p *mapProbe, answers []hostAnswer, r *mapRouter, plan *conductor.AddressPlan, domain string) []mapHost {
	out := make([]mapHost, len(answers))
	at := map[string]int{}
	for i, a := range answers {
		at[a.host.Name] = i
		h := mapHost{Name: a.host.Name, Addr: a.ip, Router: i == 0, Conductor: i == 0 && env.SameMachine != nil,
			Cards: []mapCard{}, Services: []mapService{}, reach: reach{reachOK, "answers"}}
		lan := hostPort(a.info.Interfaces, a.ip)
		if i == 0 {
			lan = r.LANCard
		}
		for _, c := range a.info.Interfaces {
			mc := mapCard{Name: c.Name, Addresses: ownAddresses(c, plan), NoCable: c.NoCable}
			switch {
			case c.Name == lan:
				mc.Use = "company network"
			case i == 0 && c.Name == r.WANCard:
				mc.Use = "internet"
			case strings.HasPrefix(c.Name, "wg"):
				mc.Use = "VPN"
			}
			h.Cards = append(h.Cards, mc)
		}
		if a.err != nil {
			h.reach = reach{reachFailed, "does not answer on " + a.ip + ": " + a.err.Error() + ". Check that it is on and connected to the same switch as the conductor"}
		} else if a.listErr != nil {
			h.reach = reach{reachWarning, "answers, but cannot list its services: " + a.listErr.Error()}
		}
		out[i] = h
	}
	if len(answers) == 0 {
		return out
	}

	known := map[string]bool{} // host/workload that is on the map
	placementsMu.Lock()
	placed, err := env.loadPlacements()
	placementsMu.Unlock()
	if err != nil {
		placed = &placements{}
	}
	for _, sv := range shownServices {
		i, running := findWorkload(answers, at, placed.Deployed[sv.workloads[0]], sv.workloads[0])
		if !running && !env.shouldRun(sv, placed) {
			continue
		}
		for _, w := range sv.workloads {
			known[answers[i].host.Name+"/"+w] = true
		}
		out[i].Services = append(out[i].Services, env.builtIn(ctx, p, sv, answers[i], plan, domain))
	}
	apps, _, _ := env.fileApps(ctx)
	for _, app := range apps {
		i, ok := at[cmp.Or(app.Host, answers[0].host.Name)]
		if !ok {
			continue // the apps step says that its host is not paired
		}
		known[answers[i].host.Name+"/"+appWorkload(app.Name)] = true
		out[i].Services = append(out[i].Services, env.mapApp(ctx, p, app, answers[i], plan, domain))
	}
	for i, a := range answers {
		var rest []mapService
		for n, w := range a.workloads {
			if known[a.host.Name+"/"+n] || slices.Contains(quietWorkloads, n) {
				continue
			}
			s := mapService{Name: strings.TrimPrefix(n, agentapi.AppPrefix), Workload: n, App: isApp(n), reach: reach{reachOK, "running on the host"}}
			if w.Kind == agentapi.VM {
				s.Detail = "a virtual computer, which gets its address via DHCP"
			}
			if w.State != agentapi.Running {
				s.reach = reach{reachFailed, "is " + string(w.State)}
			}
			rest = append(rest, s)
		}
		slices.SortFunc(rest, func(a, b mapService) int { return cmp.Compare(a.Workload, b.Workload) })
		out[i].Services = append(out[i].Services, rest...)
	}
	return out
}

// ownAddresses are the card's addresses without those of the router and the
// services, which are shown where they belong.
func ownAddresses(c agentapi.Interface, plan *conductor.AddressPlan) []string {
	out := []string{}
	for _, a := range c.Addresses {
		if pre, err := netip.ParsePrefix(a); err == nil && plan != nil {
			if pre.Addr() == plan.Router {
				continue
			}
			taken := false
			for _, s := range plan.Services {
				taken = taken || pre.Addr() == s
			}
			if taken {
				continue
			}
		}
		out = append(out, a)
	}
	return out
}

// findWorkload is the host the workload is on: the one it was last deployed
// on, otherwise any that has it. Without one it is where it should be.
func findWorkload(answers []hostAnswer, at map[string]int, deployed, workload string) (host int, found bool) {
	i, ok := at[deployed]
	if ok {
		if _, found := answers[i].workloads[workload]; found {
			return i, true
		}
	}
	for j, a := range answers {
		if _, found := a.workloads[workload]; found {
			return j, true
		}
	}
	return i, false // the router when it is not recorded
}

// shouldRun says whether a service that is on no host is missing, and not
// just something the company has not chosen.
func (env *Env) shouldRun(sv shownService, placed *placements) bool {
	if !env.stepDone(sv.step) {
		return false
	}
	switch _, movable := movableNamed(sv.step); {
	case sv.step == wafStepID:
		return env.wafActive()
	case movable:
		return placed.Deployed[sv.workloads[0]] != ""
	case sv.step == "mail":
		return env.mailOn()
	case sv.step == "intake":
		return env.intakeSetting().On
	}
	return true
}

// down says what is wrong with the workloads according to the host, if
// anything. A host that has not said gets the benefit of the doubt.
func down(a hostAnswer, workloads ...string) string {
	if a.workloads == nil {
		return ""
	}
	for _, n := range workloads {
		w, ok := a.workloads[n]
		switch {
		case !ok:
			return n + " is not on the host " + a.host.Name + ". Run its step again on the Plan page"
		case w.State != agentapi.Running:
			return n + " is " + string(w.State) + " on the host " + a.host.Name + ". Its log is on the Computers page"
		}
	}
	return ""
}

func (env *Env) builtIn(ctx context.Context, p *mapProbe, sv shownService, a hostAnswer, plan *conductor.AddressPlan, domain string) mapService {
	s := mapService{Name: sv.name, Workload: sv.workloads[0]}
	proto := "tcp"
	if sv.try == tryDNS || sv.try == tryNTP {
		proto = "udp"
	}
	if sv.port != 0 {
		s.Port = proto + " " + strconv.Itoa(sv.port)
	} else if sv.udp != 0 {
		s.Port = "udp " + strconv.Itoa(sv.udp)
	}
	name := cmp.Or(sv.dns, string(sv.service))
	if name != "" && domain != "" {
		s.DNS = name + "." + domain
		if sv.web {
			s.URL = "https://" + s.DNS
		}
	}
	switch {
	case sv.step == "intake":
		s.Addr, s.Port = a.ip, "tcp "+strconv.Itoa(intakePort)
	case plan == nil:
	case sv.service == "":
		s.Addr = plan.Router.String()
	default:
		s.Addr = plan.Services[sv.service].String()
	}
	s.try = func() reach {
		if d := down(a, sv.workloads...); d != "" {
			return reach{reachFailed, d}
		}
		if sv.try == tryNone || s.Addr == "" {
			return untried(a)
		}
		ctx, cancel := context.WithTimeout(ctx, mapProbeTimeout)
		defer cancel()
		addr := net.JoinHostPort(s.Addr, strconv.Itoa(sv.port))
		var err error
		switch sv.try {
		case tryDNS:
			if _, err = p.lookup(ctx, s.Addr, s.DNS); err == nil {
				if _, err := p.lookup(ctx, s.Addr, nettest.LookupName); err != nil {
					return reach{reachWarning, "finds the company's names but not names on the internet: " + err.Error() + ". The Internet page tests the way out step by step"}
				}
			}
		case tryNTP:
			err = p.ntp(ctx, addr)
		case tryTCP:
			err = p.dial(ctx, addr)
		case tryTLS:
			var c *tls.Config
			if c, err = env.mapTLS(s.DNS); err != nil {
				return reach{reachUnknown, err.Error()}
			}
			err = p.tls(ctx, addr, c)
		}
		want := s.Addr
		if plan != nil && slices.Contains(company.WAFServices, string(sv.service)) && env.wafActive() {
			want = plan.Services[conductor.SvcWAF].String()
		}
		return env.named(ctx, p, plan, s, want, answered(a, s, err))
	}
	return s
}

// named adds to a service that answers on its address whether the company's DNS
// has its name, which is what people use. want is the address the name goes to.
// When the DNS does not answer at all, that shows on the DNS itself.
func (env *Env) named(ctx context.Context, p *mapProbe, plan *conductor.AddressPlan, s mapService, want string, r reach) reach {
	if r.State == reachFailed || plan == nil || s.DNS == "" || !env.stepDone("dns") {
		return r
	}
	const again = ". Run the step DNS again on the Plan page"
	got, err := p.lookup(ctx, plan.Router.String(), s.DNS)
	switch {
	case errors.Is(err, nettest.ErrNoAddress):
		return reach{reachFailed, "answers on " + s.Addr + ", but the name " + s.DNS + " is not in the company's DNS, so nobody finds it" + again}
	case err == nil && !slices.ContainsFunc(got, func(a netip.Addr) bool { return a.String() == want }):
		return reach{reachFailed, fmt.Sprintf("answers on %s, but the company's DNS says that %s is %v and not %s%s", s.Addr, s.DNS, got, want, again)}
	}
	return r
}

// mapOwnNames is whether the conductor's own machine finds the company's
// names, which the links on its screen need (ADR 0037).
func (env *Env) mapOwnNames(ctx context.Context, p *mapProbe, plan *conductor.AddressPlan, domain string) reach {
	if plan == nil || domain == "" || !env.stepDone("dns") {
		return reach{State: reachOK}
	}
	ctx, cancel := context.WithTimeout(ctx, mapProbeTimeout)
	defer cancel()
	name := "dns." + domain
	if got, err := p.own(ctx, name); err != nil || !slices.Contains(got, plan.Router) {
		if _, err := p.lookup(ctx, plan.Router.String(), name); err != nil {
			return reach{State: reachOK} // the fault is in the DNS, which says so itself
		}
		return reach{reachWarning, "this machine does not find the company's names, so the links to the services do not work on its own screen. They work on computers that get their address from the company network. Restart the conductor to set it up again"}
	}
	return reach{reachOK, "finds the company's names"}
}

// untried is for what the conductor has no way of trying.
func untried(a hostAnswer) reach {
	if a.workloads == nil {
		return reach{reachUnknown, "the host " + a.host.Name + " does not say whether it is running"}
	}
	return reach{reachOK, "running on the host. The conductor has no way of trying it over the network"}
}

// answered is the outcome of an attempt.
func answered(a hostAnswer, s mapService, err error) reach {
	var cert *tls.CertificateVerificationError
	switch {
	case err == nil:
		return reach{reachOK, "answers on " + s.Port}
	case errors.As(err, &cert):
		return reach{reachWarning, "answers on " + s.Port + ", but its certificate is not accepted: " + cert.Err.Error()}
	case a.workloads == nil:
		return reach{reachFailed, "does not answer on " + s.Addr + " " + s.Port + ", and neither does the host " + a.host.Name}
	}
	return reach{reachFailed, "is running on the host " + a.host.Name + " but does not answer on " + s.Addr + " " + s.Port + ": " + err.Error()}
}

// mapTLS checks a service's certificate against the company CA. The backup
// store requires a client certificate.
func (env *Env) mapTLS(name string) (*tls.Config, error) {
	_, pool, err := env.companyCA()
	if err != nil {
		return nil, err
	}
	c := &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}
	if env.Secrets != nil {
		if crt, err := tls.X509KeyPair([]byte(env.Secrets.value("socd.klient.dirigent.crt")), []byte(env.Secrets.value("socd.klient.dirigent.key"))); err == nil {
			c.Certificates = []tls.Certificate{crt}
		}
	}
	return c, nil
}

// mapApp is one of the company's own apps (ADR 0026), on its host's address.
func (env *Env) mapApp(ctx context.Context, p *mapProbe, app company.App, a hostAnswer, plan *conductor.AddressPlan, domain string) mapService {
	s := mapService{Name: app.Name, Workload: appWorkload(app.Name), App: true}
	tcp := 0
	if app.HasName() {
		s.Addr = a.ip
		if domain != "" {
			s.DNS = app.Name + "." + domain
		}
	}
	if app.Port != 0 {
		s.Port = "tcp 443"
		if s.DNS != "" {
			s.URL = "https://" + s.DNS
		}
	} else if len(app.Ports) > 0 {
		s.Port = fmt.Sprintf("%s %d", app.Ports[0].Protocol(), app.Ports[0].Port)
		if app.Ports[0].Protocol() == "tcp" {
			tcp = app.Ports[0].Port
		}
	}
	want := s.Addr
	if plan != nil && app.BehindWAF() && env.wafActive() {
		want = plan.Services[conductor.SvcWAF].String()
	}
	s.try = func() reach {
		if _, ok := a.workloads[s.Workload]; a.workloads != nil && !ok && !env.stepDone(appsStepID) {
			return reach{reachUnknown, "not deployed yet; see the Apps page"}
		}
		if d := down(a, s.Workload); d != "" {
			return reach{reachFailed, d}
		}
		ctx, cancel := context.WithTimeout(ctx, mapProbeTimeout)
		defer cancel()
		switch {
		case app.Port != 0 && domain != "":
			return env.named(ctx, p, plan, s, want, answered(a, s, p.app(ctx, a.ip, domain, app)))
		case tcp != 0:
			return env.named(ctx, p, plan, s, want, answered(a, s, p.dial(ctx, net.JoinHostPort(a.ip, strconv.Itoa(tcp)))))
		}
		return untried(a)
	}
	return s
}

// networkMapAPI is the map's API, /api/network/map.
func (env *Env) networkMapAPI(p *mapProbe) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, env.mapView(r.Context(), p))
	})
}
