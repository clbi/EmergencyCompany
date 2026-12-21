package klientagent

// Datorns VPN-tunnel (ADR 0018). Agenten håller tunneln uppe hela tiden,
// från start och oavsett vem som är inloggad, utom när datorn sitter på
// kontorets nät (kabel eller Wi-Fi). Kontoret känns igen på att datorn har
// en adress i kontorets nät och att klienthanteringen svarar på sin
// LAN-adress med ett certifikat från företagets CA; en adress i samma nät på
// ett hotell räcker alltså inte.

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

	"github.com/clbi/emergencycompany/internal/klientapi"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Tunnel är datorns WireGuard-tunnel på en plattform.
type Tunnel interface {
	// Up startar tunneln med inställningen, eller ändrar den om den redan
	// är uppe.
	Up(ctx context.Context, key wgtypes.Key, v klientapi.VPN) error
	// Down tar ner tunneln. Den gör inget om tunneln redan är nere.
	Down(ctx context.Context) error
	// Interface är tunnelns gränssnitt, som inte räknas när agenten letar
	// efter kontorets nät.
	Interface() string
}

// Filer och tider för tunneln.
const (
	vpnKeyFile = "vpn.key"
	// vpnFile är senaste inställningen, så att tunneln kommer upp efter en
	// omstart utanför kontoret innan agenten kan checka in.
	vpnFile = "vpn.json"
	// TunnelName är gränssnittets namn på Linux och tunnelns på Windows.
	TunnelName = "ec-vpn"
	// vpnTick är hur ofta agenten ser efter om datorn bytt nät.
	vpnTick = 10 * time.Second
	// vpnRecheck är hur ofta agenten frågar igen om den har en adress i
	// kontorets nät men inte fick svar, ifall det var tillfälligt.
	vpnRecheck   = 10 * time.Minute
	probeTimeout = 4 * time.Second
)

// vpnState är tunnelns läge i agenten.
type vpnState struct {
	mu      sync.Mutex
	cfg     *klientapi.VPN
	changed chan struct{}
	status  klientapi.VPNStatus

	// Bara i loopen.
	fingerprint string
	checked     time.Time
	office      bool
	up          bool
	applied     string // inställningen som tunneln har, som JSON
}

func (a *Agent) vpn() *vpnState {
	a.vpnOnce.Do(func() {
		a.vpnSt = &vpnState{changed: make(chan struct{}, 1), status: klientapi.VPNStatus{State: klientapi.VPNOff}}
		if b, err := os.ReadFile(filepath.Join(a.Dir, vpnFile)); err == nil {
			var v klientapi.VPN
			if json.Unmarshal(b, &v) == nil && v.Address != "" {
				a.vpnSt.cfg = &v
			}
		}
	})
	return a.vpnSt
}

// vpnKey läser tunnelns privata nyckel, eller skapar den.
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

// vpnReport är tunnelns läge till incheckningen, eller nil om datorn inte
// kan ha någon tunnel.
func (a *Agent) vpnReport() *klientapi.VPNStatus {
	if a.Tunnel == nil {
		return nil
	}
	key, err := a.vpnKey()
	if err != nil {
		a.fail("VPN-nyckel: %v", err)
		return nil
	}
	st := a.vpn()
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.status
	s.PublicKey = key.PublicKey().String()
	return &s
}

// setVPN sparar inställningen från en incheckning och väcker loopen.
func (a *Agent) setVPN(v *klientapi.VPN) {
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
		a.fail("spara VPN-inställningen: %v", err)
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

// runVPN håller tunneln i rätt läge tills ctx avbryts.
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
			// Tunneln får vara kvar när agenten stoppas: på Windows har
			// WireGuard en egen tjänst, och på Mac och Linux försvinner
			// den med processen.
			return
		case <-t.C:
		case <-st.changed:
		}
	}
}

// vpnStep är ett varv i loopen: se efter var datorn är och sätt tunneln.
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
		a.setVPNStatus(klientapi.VPNOff, "", nil)
		return
	}
	addrs := a.localAddrs(a.Tunnel.Interface())
	candidate := inOffice(addrs, cfg.Office)
	fp := mustJSON(addrs) + mustJSON(*cfg)
	now := a.now()
	if fp != st.fingerprint || (candidate && !st.office && now.Sub(st.checked) >= vpnRecheck) {
		office := false
		if candidate {
			// Frågan ska gå direkt på nätet och inte genom tunneln.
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
		a.setVPNStatus(klientapi.VPNOffice, cfg.Address, nil)
		return
	}
	want := mustJSON(*cfg)
	if st.up && st.applied == want {
		a.setVPNStatus(klientapi.VPNUp, cfg.Address, nil)
		return
	}
	key, err := a.vpnKey()
	if err == nil {
		err = a.Tunnel.Up(ctx, key, *cfg)
	}
	if err != nil {
		a.setVPNStatus(klientapi.VPNError, cfg.Address, err)
		return
	}
	st.up, st.applied = true, want
	a.log().Info("the VPN tunnel is up", "address", cfg.Address, "server", cfg.Endpoint)
	a.setVPNStatus(klientapi.VPNUp, cfg.Address, nil)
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
	st.status = klientapi.VPNStatus{State: state, Address: addr, Error: msg, Since: a.now().UTC().Truncate(time.Second)}
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// localAddrs är datorns IPv4-adresser på andra gränssnitt än tunneln.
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

// inOffice säger om någon adress ligger i kontorets nät.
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

// probeOffice frågar klienthanteringen på dess LAN-adress. Den lyckas bara
// om certifikatet är utfärdat av företagets CA för rätt namn.
func (a *Agent) probeOffice(ctx context.Context, addr, name string) error {
	if a.Probe != nil {
		return a.Probe(ctx, addr, name)
	}
	if addr == "" || name == "" {
		return errors.New("klienthanteringen har inte sagt hur kontoret känns igen")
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

// WGQuickConfig är tunneln i wg-quick-format, som WireGuard för Windows
// läser.
func WGQuickConfig(key wgtypes.Key, v klientapi.VPN) string {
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
