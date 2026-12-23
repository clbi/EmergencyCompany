package main

// The settings on the Network page (ADR 0036): each machine's card, address,
// gateway and DNS from the installation, and the plan's network and internet
// card. A mistake here can cut the machine off, so a machine puts its old
// settings back by itself unless it is shown to work on the new ones: the
// conductor checks the hosts, and the technician says that the conductor can be
// reached.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/plan"
)

const (
	// conductorID is the conductor's own machine among the machines.
	conductorID = "conductor"
	// confirmTime is how long the technician has to open the page on the
	// conductor's new address and sign in. The hosts wait a little longer, so
	// that they are still waiting when the conductor confirms them.
	confirmTime     = 5 * time.Minute
	hostConfirmTime = confirmTime + time.Minute
	// hostOnlyTime is for a change that the conductor confirms itself.
	hostOnlyTime = 2 * time.Minute
	// oldSubnetsFile lists the networks the environment has left.
	oldSubnetsFile = "old-subnets.json"
	// ownAddressFile is the conductor's address when the services were set up.
	ownAddressFile = "own-address"
)

// networkChange is a change on its way.
type networkChange struct {
	Conductor *netconfig.Network
	Hosts     map[string]netconfig.Network
	Answers   map[string]string
}

// networkSettings changes the network settings.
type networkSettings struct {
	env *Env
	// own is the conductor's own machine; nil when it is not installed, as in a
	// development environment.
	own  hostagent.NetworkManager
	name string // the machine's hostname
	port string // the GUI's port
	log  *slog.Logger
	// delay lets the answer to the browser out before the address changes, and
	// wait is how long a host is given to answer on its new address.
	delay, wait time.Duration

	mu     sync.Mutex
	change *networkChange
	busy   bool // the change is being confirmed or undone
	// result says how the last change went.
	result   string
	resultOK bool
	// elsewhere are hosts that say that they have another address than the one
	// the conductor knows, but don't answer there.
	elsewhere map[string]string
}

func newNetworkSettings(env *Env, own hostagent.NetworkManager, listen string, log *slog.Logger) *networkSettings {
	name, _ := os.Hostname()
	_, port, _ := net.SplitHostPort(listen)
	return &networkSettings{env: env, own: own, name: name, port: port, log: log, delay: time.Second, wait: 40 * time.Second, elsewhere: map[string]string{}}
}

// networkMachine is a machine on the Network page.
type networkMachine struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Conductor and Host are what runs on the machine, and Router says that it
	// is the host with the internet card.
	Conductor bool              `json:"conductor"`
	Host      bool              `json:"host"`
	Router    bool              `json:"router"`
	Network   netconfig.Network `json:"network"`
	Cards     []netconfig.NIC   `json:"cards"`
	Error     string            `json:"error,omitempty"`
}

type networkPending struct {
	// Seconds are left until the old settings come back.
	Seconds int `json:"seconds"`
	// Confirm says that the technician has to confirm; otherwise the conductor
	// does it itself when the hosts answer.
	Confirm bool   `json:"confirm"`
	URL     string `json:"url,omitempty"`
}

type networkSettingsView struct {
	Machines []networkMachine `json:"machines"`
	Subnet   string           `json:"subnet,omitempty"`
	// SubnetFixed says why the IP network cannot be changed, if it cannot.
	SubnetFixed string          `json:"subnetFixed,omitempty"`
	WAN         string          `json:"wan,omitempty"`
	Warnings    []string        `json:"warnings"`
	Pending     *networkPending `json:"pending,omitempty"`
	Result      string          `json:"result,omitempty"`
	ResultOK    bool            `json:"resultOK"`
}

// ownHost says whether the paired host name is the conductor's own machine.
func (ns *networkSettings) ownHost(name string) bool {
	return ns.env.SameMachine != nil && name == ns.name
}

func (ns *networkSettings) machines(ctx context.Context) []networkMachine {
	var out []networkMachine
	hs := ns.env.Hosts.List()
	if ns.own != nil {
		m := networkMachine{ID: conductorID, Name: ns.name, Conductor: true, Host: ns.env.SameMachine != nil}
		m.Router = m.Host && (len(hs) == 0 || ns.ownHost(hs[0].Name))
		var err error
		if m.Network, err = ns.own.Current(); err == nil {
			m.Cards, err = ns.own.NICs()
		}
		if err != nil {
			m.Error = err.Error()
		}
		out = append(out, m)
	}
	remote := make([]*networkMachine, len(hs))
	var wg sync.WaitGroup
	for i, h := range hs {
		if ns.ownHost(h.Name) {
			continue
		}
		remote[i] = &networkMachine{ID: h.Name, Name: h.Name, Host: true, Router: i == 0}
		wg.Add(1)
		go func(m *networkMachine) {
			defer wg.Done()
			c, err := ns.env.Hosts.Client(m.Name)
			if err == nil {
				hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				var s agentapi.NetworkStatus
				if s, err = c.Network(hctx); err == nil {
					m.Network, m.Cards = s.Network, s.Cards
					return
				}
			}
			m.Error = "The host is not answering: " + err.Error()
			if errors.Is(err, agentapi.ErrUnknownCall) {
				m.Error = err.Error()
			}
			ns.mu.Lock()
			defer ns.mu.Unlock()
			if a := ns.elsewhere[m.Name]; a != "" {
				m.Error += ". It says that it has the address " + a + " but cannot be reached there: the conductor is in another network, or the cable is in the wrong card."
			} else if !errors.Is(err, agentapi.ErrUnknownCall) {
				m.Error += ". If its network settings are wrong, change them on its own screen with Alt+F2; the conductor finds it again by itself."
			}
		}(remote[i])
	}
	wg.Wait()
	for _, m := range remote {
		if m != nil {
			out = append(out, *m)
		}
	}
	return out
}

func (ns *networkSettings) view(ctx context.Context) networkSettingsView {
	v := networkSettingsView{Machines: ns.machines(ctx), Warnings: []string{}, Subnet: ns.env.savedAnswer(conductor.QSubnet)}
	if v.Machines == nil {
		v.Machines = []networkMachine{}
	}
	if w := ns.env.savedAnswer(conductor.QWAN); w != "" {
		v.WAN = nameOf(w)
	}
	if v.Subnet != "" {
		v.SubnetFixed = ns.subnetFixed(ctx)
		d, h := ns.env.installedAddrs()
		if err := checkSubnet(v.Subnet, d, h); err != nil {
			v.Warnings = append(v.Warnings, sentence(err.Error()))
		}
	}
	for _, m := range v.Machines {
		if m.Router && v.WAN != "" && m.Network.Interface == v.WAN {
			v.Warnings = append(v.Warnings, fmt.Sprintf("%s uses the card %s for both the company network and the internet. Choose the right card to the internet below.", m.Name, v.WAN))
		}
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	v.Result, v.ResultOK = ns.result, ns.resultOK
	switch {
	case ns.own != nil && ns.own.Pending() != nil:
		p := ns.own.Pending()
		v.Pending = &networkPending{Seconds: p.Left, Confirm: true, URL: ns.url(p.New)}
	case ns.change != nil:
		v.Pending = &networkPending{}
		if n := ns.change.Conductor; n != nil {
			// About to change. The page has to know the new address now, since it
			// loses the contact in a moment.
			v.Pending = &networkPending{Seconds: int(confirmTime.Seconds()), Confirm: true, URL: ns.url(*n)}
		}
	}
	if v.Pending != nil {
		// The machines and the plan don't match until the change is finished.
		v.Warnings = []string{}
	}
	return v
}

func (ns *networkSettings) url(n netconfig.Network) string {
	if n.DHCP {
		return ""
	}
	return "http://" + net.JoinHostPort(n.Address.Addr().String(), ns.port) + "/network.html"
}

// subnetFixed says why the environment's IP network cannot be changed. The
// services get new addresses when their steps run again; what has saved an
// address for good somewhere else does not.
func (ns *networkSettings) subnetFixed(ctx context.Context) string {
	if ns.env.Secrets != nil && ns.env.Secrets.value(secretSambaActive) != "" {
		return "The IP network cannot be changed after the Windows domain (Samba AD) has been created, since the domain controller cannot change address. It requires a new installation."
	}
	if ns.env.stepDone("klienthantering") {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if cs, err := ns.env.clients(cctx); err != nil {
			return "The IP network cannot be changed right now, since client management does not say whether there are computers in it: " + err.Error()
		} else if len(cs) > 0 {
			return fmt.Sprintf("The IP network cannot be changed while %d computers are in client management. They trust the company's certificates for the old network only, and would lose contact.", len(cs))
		}
	}
	if ns.env.stepDone("vpn") {
		vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		devs, err := ns.env.vpnDevices(vctx)
		n := len(devs)
		if err != nil {
			if f := ns.env.desired(ctx); f != nil {
				n = len(f.VPN.Devices)
			}
		}
		if n > 0 {
			return fmt.Sprintf("The IP network cannot be changed while %d of the users' own devices are in the VPN, since their settings contain the old network. Remove them on the VPN page first and add them again afterwards.", n)
		}
	}
	return ""
}

type networkRequest struct {
	Machines map[string]netconfig.Network `json:"machines"`
	Subnet   string                       `json:"subnet"`
	WAN      string                       `json:"wan"`
}

// errRequest is something the technician can correct.
type errRequest struct{ error }

func badRequest(format string, a ...any) error { return errRequest{fmt.Errorf(format, a...)} }

// check works out the change and refuses what would not work.
func (ns *networkSettings) check(ctx context.Context, req networkRequest) (*networkChange, error) {
	ch := &networkChange{Hosts: map[string]netconfig.Network{}, Answers: map[string]string{}}
	machines := ns.machines(ctx)
	byID := map[string]*networkMachine{}
	for i := range machines {
		byID[machines[i].ID] = &machines[i]
	}
	for _, id := range slices.Sorted(maps.Keys(req.Machines)) {
		n, m := req.Machines[id], byID[id]
		switch {
		case m == nil:
			return nil, badRequest("there is no machine %q", id)
		case m.Error != "":
			return nil, badRequest("%s: %s", m.Name, m.Error)
		case n.Equal(m.Network):
			continue
		case n.DHCP && m.Host:
			return nil, badRequest("%s runs the company's services and needs a static address", m.Name)
		}
		if err := n.ValidateChange(); err != nil {
			return nil, badRequest("%s: %w", m.Name, err)
		}
		if n.Interface != "" && !slices.ContainsFunc(m.Cards, func(c netconfig.NIC) bool { return c.Name == n.Interface }) {
			return nil, badRequest("%s has no network card %s", m.Name, n.Interface)
		}
		m.Network = n
		if id == conductorID {
			ch.Conductor = &n
		} else {
			ch.Hosts[id] = n
		}
	}

	// The addresses as they will be.
	var own, hostsAt []machineAddr
	used := map[netip.Addr]string{}
	for _, m := range machines {
		a := m.Network.Address
		if m.Error != "" || m.Network.DHCP || !a.IsValid() {
			continue
		}
		if other := used[a.Addr()]; other != "" {
			return nil, badRequest("%s and %s cannot both have the address %s", other, m.Name, a.Addr())
		}
		used[a.Addr()] = m.Name
		if m.Conductor {
			own = append(own, machineAddr{Who: "the conductor", Addr: a.Addr(), Prefix: a})
		} else {
			hostsAt = append(hostsAt, machineAddr{Who: "the host " + m.Name, Addr: a.Addr()})
		}
	}
	cur := ns.env.savedAnswer(conductor.QSubnet)
	subnet := cur
	if s := strings.TrimSpace(req.Subnet); s != "" {
		if cur == "" {
			return nil, badRequest("the IP network is chosen on the Plan page, where the question is not answered yet")
		}
		ap, err := conductor.PlanAddresses(s)
		if err != nil {
			return nil, errRequest{err}
		}
		if subnet = ap.Subnet.String(); subnet != cur {
			if why := ns.subnetFixed(ctx); why != "" {
				return nil, errRequest{errors.New(why)}
			}
			ch.Answers[conductor.QSubnet] = subnet
		}
	}
	if subnet != "" {
		if err := checkSubnet(subnet, own, hostsAt); err != nil {
			return nil, errRequest{err}
		}
	}

	oldWAN := ns.env.savedAnswer(conductor.QWAN)
	wan := strings.TrimSpace(req.WAN)
	if wan != "" && oldWAN == "" {
		return nil, badRequest("the card to the internet is chosen on the Plan page, where the question is not answered yet")
	}
	if oldWAN != "" {
		if wan == "" {
			wan = nameOf(oldWAN)
		}
		for _, m := range machines {
			if !m.Router || m.Error != "" {
				continue
			}
			if m.Network.Interface == wan {
				return nil, badRequest("%s cannot use the card %s for both the company network and the internet. Choose another card for one of them", m.Name, wan)
			}
			if wan != nameOf(oldWAN) && !slices.ContainsFunc(m.Cards, func(c netconfig.NIC) bool { return c.Name == wan }) {
				return nil, badRequest("%s has no network card %s", m.Name, wan)
			}
		}
		if wan != nameOf(oldWAN) {
			ch.Answers[conductor.QWAN] = wan
		}
	}
	if ch.Conductor == nil && len(ch.Hosts) == 0 && len(ch.Answers) == 0 {
		return nil, badRequest("nothing is changed")
	}
	return ch, nil
}

// start begins the change. It returns the address to confirm on, if the
// technician has to.
func (ns *networkSettings) start(ctx context.Context, req networkRequest) error {
	ns.mu.Lock()
	if ns.change != nil || (ns.own != nil && ns.own.Pending() != nil) {
		ns.mu.Unlock()
		return errRequest{netconfig.ErrPending}
	}
	ns.change, ns.busy, ns.result = &networkChange{}, true, ""
	ns.mu.Unlock()
	ch, err := ns.check(ctx, req)
	if err == nil && ch.Conductor != nil {
		if err = ns.own.Check(*ch.Conductor); err != nil {
			err = errRequest{err}
		}
	}
	keep := hostOnlyTime
	if err == nil {
		if ch.Conductor != nil {
			keep = hostConfirmTime
		}
		var started []string
		for _, name := range slices.Sorted(maps.Keys(ch.Hosts)) {
			var c *agentapi.Client
			if c, err = ns.env.Hosts.Client(name); err == nil {
				err = c.SetNetwork(ctx, ch.Hosts[name], keep)
			}
			if err != nil {
				err = fmt.Errorf("the host %s: %w", name, err)
				// Those that have started go back by themselves; this is faster.
				ns.revertHosts(started, ch)
				break
			}
			started = append(started, name)
		}
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if err != nil {
		ns.change, ns.busy = nil, false
		return err
	}
	bg := context.WithoutCancel(ctx)
	ns.log.Warn("changing the network settings", "conductor", ch.Conductor != nil, "hosts", len(ch.Hosts), "answers", ch.Answers)
	switch {
	case ch.Conductor != nil:
		ns.change = ch
		time.AfterFunc(ns.delay, func() {
			err := ns.own.Apply(bg, *ch.Conductor, confirmTime)
			ns.mu.Lock()
			ns.busy = false
			ns.mu.Unlock()
			if err != nil {
				ns.revertHosts(slices.Sorted(maps.Keys(ch.Hosts)), ch)
				ns.finish(false, "The conductor's network settings could not be changed: "+err.Error())
			}
		})
	case len(ch.Hosts) > 0:
		ns.change = ch
		go func() {
			if err := ns.confirmHosts(bg, ch, ns.wait); err != nil {
				ns.finish(false, sentence(err.Error())+" The host puts its old settings back by itself within two minutes.")
				return
			}
			ns.done(bg, ch)
		}()
	default:
		ns.change = ch
		// Nothing but the plan: there is nothing to confirm.
		go ns.done(bg, ch)
	}
	return nil
}

func hostAddr(n netconfig.Network) string { return n.Address.Addr().String() }

// confirmHosts confirms the hosts once all of them answer on their new
// addresses, which is also the proof that they can be reached there.
func (ns *networkSettings) confirmHosts(ctx context.Context, ch *networkChange, wait time.Duration) error {
	names := slices.Sorted(maps.Keys(ch.Hosts))
	clients := map[string]*agentapi.Client{}
	deadline := time.Now().Add(wait)
	for _, name := range names {
		c, err := ns.env.Hosts.ClientAt(name, hostAddr(ch.Hosts[name]))
		if err != nil {
			return err
		}
		clients[name] = c
		for {
			actx, cancel := context.WithTimeout(ctx, 4*time.Second)
			var s agentapi.NetworkStatus
			s, err = c.Network(actx)
			cancel()
			if err == nil && s.Pending == nil {
				err = errors.New("it has not changed its settings")
			}
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the host %s does not answer on the new address %s: %w", name, hostAddr(ch.Hosts[name]), err)
			}
			time.Sleep(min(ns.wait/10, time.Second))
		}
	}
	for _, name := range names {
		if err := clients[name].ConfirmNetwork(ctx); err != nil {
			return fmt.Errorf("the host %s: %w", name, err)
		}
	}
	return nil
}

// revertHosts asks hosts to go back at once. Those that don't hear it do it by
// themselves.
func (ns *networkSettings) revertHosts(names []string, ch *networkChange) {
	for _, name := range names {
		for _, addr := range []string{hostAddr(ch.Hosts[name]), ""} {
			c, err := ns.env.Hosts.ClientAt(name, addr)
			if err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			err = c.RevertNetwork(ctx)
			cancel()
			if err == nil {
				break
			}
		}
	}
}

// confirm keeps the conductor's new settings, and the hosts' that changed with it.
func (ns *networkSettings) confirm(ctx context.Context) error {
	ns.mu.Lock()
	ch := ns.change
	if ns.busy || ns.own == nil || ns.own.Pending() == nil {
		busy := ns.busy
		ns.mu.Unlock()
		if busy {
			return errRequest{errors.New("the change is not finished yet, try again in a moment")}
		}
		return errRequest{netconfig.ErrNotPending}
	}
	ns.busy = true
	ns.mu.Unlock()
	defer func() {
		ns.mu.Lock()
		ns.busy = false
		ns.mu.Unlock()
	}()
	if ch == nil {
		// Changed on the machine's own screen, or before the conductor restarted.
		// follow takes care of the rest.
		return ns.own.Confirm()
	}
	if err := ns.confirmHosts(ctx, ch, ns.wait); err != nil {
		return fmt.Errorf("%w. Nothing is kept yet: check the cables and try again, or go back to the old settings", err)
	}
	if err := ns.own.Confirm(); err != nil {
		return err
	}
	ns.done(context.WithoutCancel(ctx), ch)
	return nil
}

// revert goes back to the old settings before the time is up.
func (ns *networkSettings) revert() error {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if ns.busy || ns.own == nil || ns.own.Pending() == nil {
		return errRequest{netconfig.ErrNotPending}
	}
	ns.busy = true
	ch := ns.change
	time.AfterFunc(ns.delay, func() {
		if ch != nil {
			ns.revertHosts(slices.Sorted(maps.Keys(ch.Hosts)), ch)
		}
		if err := ns.own.Revert(context.Background()); err != nil {
			ns.finish(false, "The old settings could not be put back: "+err.Error())
			return
		}
		ns.finish(true, "The old settings are back.")
	})
	return nil
}

func (ns *networkSettings) finish(ok bool, msg string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.change, ns.busy, ns.result, ns.resultOK = nil, false, msg, ok
	if ok {
		ns.log.Info("network settings", "result", msg)
	} else {
		ns.log.Warn("network settings", "result", msg)
	}
}

// done carries a confirmed change into the plan.
func (ns *networkSettings) done(ctx context.Context, ch *networkChange) {
	var errs []error
	for name, n := range ch.Hosts {
		errs = append(errs, ns.env.Hosts.SetAddr(name, hostAddr(n)))
	}
	if ch.Conductor != nil {
		if _, ok := ns.env.Hosts.Get(ns.name); ok && ns.ownHost(ns.name) {
			errs = append(errs, ns.env.Hosts.SetAddr(ns.name, hostAddr(*ch.Conductor)))
		}
		errs = append(errs, ns.saveOwnAddress(*ch.Conductor))
	}
	if ch.Answers[conductor.QSubnet] != "" {
		errs = append(errs, ns.env.leaveSubnet(ns.env.savedAnswer(conductor.QSubnet), ch.Answers[conductor.QSubnet]))
	}
	errs = append(errs, ns.env.networkChanged(ctx, ch.Answers))
	if err := errors.Join(errs...); err != nil {
		ns.finish(false, "The network settings are changed, but the plan could not follow: "+err.Error())
		return
	}
	msg := "The new network settings are in use."
	if ns.env.stepDone("natverk") || len(ch.Answers) > 0 {
		msg += " The steps that use the network run again on the Plan page."
	}
	ns.finish(true, msg)
}

// networkChanged gives the plan the changed answers and runs the steps that
// use the machines' addresses again, also those that have failed.
func (env *Env) networkChanged(ctx context.Context, answers map[string]string) error {
	if env.Plan == nil {
		return nil
	}
	// The host's firewall service puts the router's and the services' addresses
	// back on the card, which lost them when it was set up again. It does so by
	// itself too, but the steps should not have to wait for it.
	if env.stepDone("router") && answers[conductor.QSubnet] == "" && answers[conductor.QWAN] == "" {
		if _, c, err := env.routerHost(); err == nil {
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if _, err := c.Restart(rctx, "brandvagg"); err != nil && env.Log != nil {
				env.Log.Warn("the firewall service could not be restarted", "error", err)
			}
			cancel()
		}
	}
	// The guard has to know the machines' new addresses first. The steps go
	// straight to the web services, which it would otherwise stop, and the step
	// that sets it comes after them. In a new network the services have new
	// addresses too, which it does not guard yet.
	if env.wafActive() && answers[conductor.QSubnet] == "" {
		s, err := env.savedSite(ctx, false)
		if err == nil {
			err = env.syncGuards(ctx, s)
		}
		if err != nil && env.Log != nil {
			env.Log.Warn("the guard for the web application firewall could not get the new addresses", "error", err)
		}
	}
	// "-" is never the answer, so this is every step that has used it.
	steps := env.Plan.Affected(plan.Change{Answers: map[string]string{conductor.QSubnet: "-"}})
	for _, id := range []string{"natverk", "router"} {
		if !slices.Contains(steps, id) {
			steps = append(steps, id)
		}
	}
	if !env.stepDone("vard") {
		steps = append(steps, "vard")
	}
	if len(answers) > 0 {
		ran, err := env.Plan.Reconcile(plan.Change{Answers: answers})
		if err != nil {
			return err
		}
		steps = slices.DeleteFunc(steps, func(id string) bool { return slices.Contains(ran, id) })
	}
	if err := env.Plan.Rerun(steps); err != nil {
		return err
	}
	if env.Env != nil {
		// company.yaml gets the new addresses at once, so that the change is not
		// taken for one that someone made in the file.
		env.Env.syncNow(ctx)
	}
	return nil
}

// leaveSubnet remembers a network the environment has left, so that the router
// takes its addresses off the LAN card.
func (env *Env) leaveSubnet(old, cur string) error {
	list := slices.DeleteFunc(env.oldSubnets(), func(s string) bool { return s == cur || s == old })
	b, err := json.Marshal(append(list, old))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(env.StateDir, oldSubnetsFile), b, 0o600)
}

func (env *Env) oldSubnets() []string {
	var out []string
	if b, err := os.ReadFile(filepath.Join(env.StateDir, oldSubnetsFile)); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func (ns *networkSettings) saveOwnAddress(n netconfig.Network) error {
	return os.WriteFile(filepath.Join(ns.env.StateDir, ownAddressFile), []byte(n.Address.String()+"\n"), 0o600)
}

// Run follows address changes that were not made on the page: on a machine's
// own screen, or undone because nobody confirmed them.
func (ns *networkSettings) Run(ctx context.Context) {
	for {
		ns.follow(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (ns *networkSettings) follow(ctx context.Context) {
	ns.mu.Lock()
	busy := ns.busy
	expired := !busy && ns.change != nil && ns.change.Conductor != nil && ns.own.Pending() == nil
	idle := ns.change == nil
	ns.mu.Unlock()
	if expired {
		ns.finish(false, "Nobody confirmed the new settings in time, so the old ones are back.")
		return
	}
	if busy || !idle {
		return
	}
	moved := false
	if ns.own != nil && ns.own.Pending() == nil {
		if n, err := ns.own.Current(); err == nil && !n.DHCP && n.Address.IsValid() {
			moved = ns.followOwn(n)
		}
	}
	if ns.env.Discovery != nil {
		for _, f := range ns.env.Discovery.Paired(40 * time.Second) {
			moved = ns.followHost(ctx, f.Hostname, f.Addr) || moved
		}
	}
	if !moved {
		return
	}
	if err := ns.env.networkChanged(ctx, nil); err != nil {
		ns.log.Error("the plan could not follow the changed address", "error", err)
	}
}

func (ns *networkSettings) followOwn(n netconfig.Network) bool {
	moved := false
	if h, ok := ns.env.Hosts.Get(ns.name); ok && ns.ownHost(ns.name) {
		if at, _, _ := net.SplitHostPort(h.APIAddr); at != hostAddr(n) {
			if err := ns.env.Hosts.SetAddr(ns.name, hostAddr(n)); err != nil {
				ns.log.Error("the host's new address could not be saved", "error", err)
				return false
			}
			moved = true
		}
	}
	b, err := os.ReadFile(filepath.Join(ns.env.StateDir, ownAddressFile))
	if last := strings.TrimSpace(string(b)); err != nil || last != n.Address.String() {
		if err := ns.saveOwnAddress(n); err != nil {
			ns.log.Error("the conductor's address could not be saved", "error", err)
			return moved
		}
		moved = moved || last != ""
	}
	if moved {
		ns.log.Warn("the conductor's address has changed", "address", n.Address.String())
	}
	return moved
}

// followHost checks a host that says it has the address addr. Only its
// certificate proves that it is the host.
func (ns *networkSettings) followHost(ctx context.Context, name, addr string) bool {
	h, ok := ns.env.Hosts.Get(name)
	if !ok || ns.ownHost(name) {
		return false
	}
	note := func(a string) {
		ns.mu.Lock()
		defer ns.mu.Unlock()
		ns.elsewhere[name] = a
	}
	if at, _, _ := net.SplitHostPort(h.APIAddr); at == addr {
		note("")
		return false
	}
	answers := func(at string) bool {
		c, err := ns.env.Hosts.ClientAt(name, at)
		if err != nil {
			return false
		}
		actx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		s, err := c.Network(actx)
		return err == nil && s.Pending == nil
	}
	if answers("") {
		note("")
		return false
	}
	if !answers(addr) {
		note(addr)
		return false
	}
	note("")
	if err := ns.env.Hosts.SetAddr(name, addr); err != nil {
		ns.log.Error("the host's new address could not be saved", "host", name, "error", err)
		return false
	}
	ns.log.Warn("the host's address has changed", "host", name, "address", addr)
	return true
}

// api is the settings' API under /api/network/settings.
func (ns *networkSettings) api() http.Handler {
	mux := http.NewServeMux()
	answer := func(w http.ResponseWriter, r *http.Request, err error) {
		var bad errRequest
		switch {
		case errors.As(err, &bad):
			httpjson.Error(w, http.StatusBadRequest, errors.New(sentence(err.Error())))
		case err != nil:
			httpjson.Error(w, http.StatusBadGateway, errors.New(sentence(err.Error())))
		default:
			httpjson.Write(w, http.StatusOK, map[string]bool{"ok": true})
		}
	}
	mux.HandleFunc("GET /api/network/settings", func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, ns.view(r.Context()))
	})
	mux.HandleFunc("POST /api/network/settings", func(w http.ResponseWriter, r *http.Request) {
		var req networkRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid address, enter for example 10.20.0.2/24, and the gateway and DNS without a prefix"))
			return
		}
		answer(w, r, ns.start(r.Context(), req))
	})
	mux.HandleFunc("POST /api/network/settings/confirm", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, ns.confirm(r.Context()))
	})
	mux.HandleFunc("POST /api/network/settings/revert", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, ns.revert())
	})
	return mux
}

// sentence makes an error message a sentence.
func sentence(s string) string {
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
