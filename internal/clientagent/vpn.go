package clientagent

// The computer's VPN tunnel (ADR 0018). The agent keeps the tunnel up all the time,
// from start and regardless of who is signed in, except when the computer is on
// the office network (cable or Wi-Fi). The office is recognised by the computer having
// an address in the office network and client management answering on its
// LAN address with a certificate from the company CA; an address in the same network at
// a hotel is therefore not enough.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Tunnel is the computer's WireGuard tunnel on a platform.
type Tunnel interface {
	// Up starts the tunnel with the setting, or changes it if it is already
	// up.
	Up(ctx context.Context, key wgtypes.Key, v clientapi.VPN) error
	// Down takes the tunnel down. It does nothing if the tunnel is already down.
	Down(ctx context.Context) error
	// Interface is the tunnel's interface, which does not count when the agent looks
	// for the office network.
	Interface() string
}

// Files and times for the tunnel.
const (
	vpnKeyFile = "vpn.key"
	// vpnFile is the latest setting, so that the tunnel comes up after a
	// restart outside the office before the agent can check in.
	vpnFile = "vpn.json"
	// TunnelName is the interface's name on Linux and the tunnel's on Windows.
	TunnelName = "ec-vpn"
	// vpnTick is how often the agent checks whether the computer has changed network.
	vpnTick = 10 * time.Second
	// vpnRecheck is how often the agent asks again if it has an address in
	// the office network but got no answer, in case it was temporary.
	vpnRecheck   = 10 * time.Minute
	probeTimeout = 4 * time.Second
)

// vpnState is the tunnel's state in the agent.
type vpnState struct {
	mu      sync.Mutex
	cfg     *clientapi.VPN
	changed chan struct{}
	status  clientapi.VPNStatus

	// Only in the loop.
	fingerprint string
	checked     time.Time
	office      bool
	up          bool
	applied     string // the setting the tunnel has, as JSON
}

func (a *Agent) vpn() *vpnState {
	a.vpnOnce.Do(func() {
		a.vpnSt = &vpnState{changed: make(chan struct{}, 1), status: clientapi.VPNStatus{State: clientapi.VPNOff}}
		if b, err := os.ReadFile(filepath.Join(a.Dir, vpnFile)); err == nil {
			var v clientapi.VPN
			if json.Unmarshal(b, &v) == nil && v.Address != "" {
				a.vpnSt.cfg = &v
			}
		}
	})
	return a.vpnSt
}

// vpnKey reads the tunnel's private key, or creates it.
func (a *Agent) vpnKey() (wgtypes.Key, error) {
	p := filepath.Join(a.Dir, vpnKeyFile)
	if b, err := os.ReadFile(p); err == nil {
		return wgtypes.ParseKey(strings.TrimSpace(string(b)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return wgtypes.Key{}, err
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return k, err
	}
	return k, os.WriteFile(p, []byte(k.String()+"\n"), 0o600)
}

// vpnReport is the tunnel's state for the check-in, or nil if the computer
// cannot have a tunnel.
func (a *Agent) vpnReport() *clientapi.VPNStatus {
	if a.Tunnel == nil {
		return nil
	}
	key, err := a.vpnKey()
	if err != nil {
		a.fail("VPN key: %v", err)
		return nil
	}
	st := a.vpn()
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.status
	s.PublicKey = key.PublicKey().String()
	return &s
}

// setVPN saves the setting from a check-in and wakes the loop.
func (a *Agent) setVPN(v *clientapi.VPN) {
	if a.Tunnel == nil {
		return
	}
	st := a.vpn()
	st.mu.Lock()
	same := (st.cfg == nil && v == nil) || (st.cfg != nil && v != nil && mustJSON(*st.cfg) == mustJSON(*v))
	st.cfg = v
	st.mu.Unlock()
	if same {
		return
	}
	p := filepath.Join(a.Dir, vpnFile)
	if v == nil {
		_ = os.Remove(p)
	} else if err := os.WriteFile(p, []byte(mustJSON(*v)), 0o600); err != nil {
		a.fail("save the VPN setting: %v", err)
	}
	select {
	case st.changed <- struct{}{}:
	default:
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// runVPN keeps the tunnel in the right state until ctx is cancelled.
func (a *Agent) runVPN(ctx context.Context) {
	if a.Tunnel == nil {
		return
	}
	st := a.vpn()
	t := time.NewTicker(vpnTick)
	defer t.Stop()
	for {
		a.vpnStep(ctx)
		select {
		case <-ctx.Done():
			// The tunnel may stay when the agent stops: on Windows
			// WireGuard has its own service, and on Mac and Linux it disappears
			// with the process.
			return
		case <-t.C:
		case <-st.changed:
		}
	}
}

// vpnStep is one round of the loop: see where the computer is and set the tunnel.
func (a *Agent) vpnStep(ctx context.Context) {
	st := a.vpn()
	st.mu.Lock()
	cfg := st.cfg
	st.mu.Unlock()

	if cfg == nil {
		if st.up || st.applied != "" {
			if err := a.Tunnel.Down(ctx); err != nil {
				a.log().Warn("could not take down the VPN tunnel", "error", err)
			}
			st.up, st.applied, st.fingerprint = false, "", ""
		}
		a.setVPNStatus(clientapi.VPNOff, "", nil)
		return
	}
	addrs := a.localAddrs(a.Tunnel.Interface())
	candidate := inOffice(addrs, cfg.Office)
	fp := mustJSON(addrs) + mustJSON(*cfg)
	now := a.now()
	if fp != st.fingerprint || (candidate && !st.office && now.Sub(st.checked) >= vpnRecheck) {
		office := false
		if candidate {
			// The query should go directly on the network and not through the tunnel.
			if st.up {
				if err := a.Tunnel.Down(ctx); err != nil {
					a.log().Warn("could not take down the VPN tunnel", "error", err)
				}
				st.up = false
			}
			err := a.probeOffice(ctx, cfg.Probe, cfg.ProbeName)
			office = err == nil
			if err != nil && st.fingerprint != fp {
				a.log().Info("address in the office network but client management does not answer there, the VPN tunnel is needed", "error", err)
			}
		}
		if office != st.office || st.fingerprint == "" {
			if office {
				a.log().Info("on the office network, the VPN tunnel is not needed")
			} else {
				a.log().Info("outside the office, the VPN tunnel should be up")
			}
		}
		st.fingerprint, st.office, st.checked = fp, office, now
	}
	if st.office {
		if st.up {
			if err := a.Tunnel.Down(ctx); err != nil {
				a.log().Warn("could not take down the VPN tunnel", "error", err)
			}
			st.up = false
		}
		a.setVPNStatus(clientapi.VPNOffice, cfg.Address, nil)
		return
	}
	want := mustJSON(*cfg)
	if st.up && st.applied == want {
		a.setVPNStatus(clientapi.VPNUp, cfg.Address, nil)
		return
	}
	key, err := a.vpnKey()
	if err == nil {
		err = a.Tunnel.Up(ctx, key, *cfg)
	}
	if err != nil {
		a.setVPNStatus(clientapi.VPNError, cfg.Address, err)
		return
	}
	st.up, st.applied = true, want
	a.log().Info("the VPN tunnel is up", "address", cfg.Address, "server", cfg.Endpoint)
	a.setVPNStatus(clientapi.VPNUp, cfg.Address, nil)
}

func (a *Agent) setVPNStatus(state, addr string, err error) {
	st := a.vpn()
	st.mu.Lock()
	defer st.mu.Unlock()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if st.status.State == state && st.status.Address == addr && st.status.Error == msg {
		return
	}
	if err != nil && st.status.Error != msg {
		a.log().Warn("the VPN tunnel did not come up", "error", err)
	}
	st.status = clientapi.VPNStatus{State: state, Address: addr, Error: msg, Since: a.now().UTC().Truncate(time.Second)}
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// localAddrs is the computer's IPv4 addresses on other interfaces than the tunnel.
func (a *Agent) localAddrs(tunnel string) []netip.Addr {
	if a.Addrs != nil {
		return a.Addrs()
	}
	var out []netip.Addr
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || (tunnel != "" && i.Name == tunnel) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && !ip.IsLinkLocalUnicast() {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// inOffice says whether any address is in the office network.
func inOffice(addrs []netip.Addr, office []string) bool {
	for _, o := range office {
		p, err := netip.ParsePrefix(o)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// probeOffice asks client management on its LAN address. It succeeds only
// if the certificate is issued by the company CA for the right name.
func (a *Agent) probeOffice(ctx context.Context, addr, name string) error {
	if a.Probe != nil {
		return a.Probe(ctx, addr, name)
	}
	if addr == "" || name == "" {
		return errors.New("client management has not said how the office is recognised")
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{RootCAs: a.rootCAs(), ServerName: name, MinVersion: tls.VersionTLS12}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// WGQuickConfig is the tunnel in wg-quick format, which WireGuard for Windows
// reads.
func WGQuickConfig(key wgtypes.Key, v clientapi.VPN) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\n", key, v.Address)
	dns := slices.Clone(v.DNS)
	if len(dns) > 0 && v.Domain != "" {
		dns = append(dns, v.Domain)
	}
	if len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		v.ServerPublicKey, v.Endpoint, strings.Join(v.Routes, ", "))
	return b.String()
}
