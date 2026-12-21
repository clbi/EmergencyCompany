package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/roll"
)

// sammaMaskin is what the conductor needs when it runs on the same machine as
// the host (the role dirigent-och-vard, ADR 0023).
type sammaMaskin struct {
	// CodePath is where the host agent leaves the pairing code (roll.CodePath).
	CodePath string
	// NetworkFile is the network setting the installer wrote, with the
	// machine's address in the company network.
	NetworkFile string
	// PairAddr is the host agent's pairing port on the machine itself. Empty
	// means 127.0.0.1.
	PairAddr string
	// Bridge is the bridge to the company network, for a machine that got its
	// address via DHCP.
	Bridge string
}

func newSammaMaskin(rollFil string) *sammaMaskin {
	if !roll.IsSammaMaskin(rollFil) {
		return nil
	}
	return &sammaMaskin{CodePath: roll.CodePath, NetworkFile: "/etc/systemd/network/10-ec.network", Bridge: "br0"}
}

// installedPrefixes reads the addresses (Address=) in a systemd-networkd file.
func installedPrefixes(path string) []netip.Prefix {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []netip.Prefix
	s := bufio.NewScanner(f)
	for s.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "Address=")
		if !ok {
			continue
		}
		if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Addrs is the machine's addresses in the company network: the installed
// address, or the bridge's address if the machine got its address via DHCP.
// The router's address (.1) and the services' addresses, which the host adds
// to the same card, don't count, so that the plan's network check doesn't
// think the conductor has taken them.
func (s *sammaMaskin) Addrs() []netip.Prefix {
	if ps := installedPrefixes(s.NetworkFile); len(ps) > 0 {
		return ps
	}
	ifc, err := net.InterfaceByName(s.Bridge)
	if err != nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok || !ip.Unmap().Is4() {
			continue
		}
		ones, _ := ipn.Mask.Size()
		// The first address is the one the machine got via DHCP; the ones
		// the host adds later come after it.
		return []netip.Prefix{netip.PrefixFrom(ip.Unmap(), ones)}
	}
	return nil
}

// pairLocal pairs the conductor with the host agent on the same machine. The
// code is read from the file the host agent writes, so the technician
// doesn't have to do anything. The host is registered with the machine's
// address in the company network, which the plan uses to suggest the LAN
// card, and its certificate is also valid for that address.
func (env *Env) pairLocal(ctx context.Context, sc *plan.StepContext) error {
	s := env.SammaMaskin
	sc.Progress(0, "pairing with the host on the same machine… waiting for the host agent")
	pairAddr := s.PairAddr
	if pairAddr == "" {
		pairAddr = fmt.Sprintf("127.0.0.1:%d", pairing.PairPort)
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		if attempt == 60 && lastErr != nil {
			// After two minutes the technician is told what is holding it up.
			sc.Progress(0, "waiting for the host agent on the same machine: "+lastErr.Error())
		}
		addrs := s.Addrs()
		if len(addrs) == 0 {
			lastErr = fmt.Errorf("the machine has no address on %s yet", s.Bridge)
			continue
		}
		code, err := roll.ReadCode(s.CodePath)
		if err != nil {
			lastErr = fmt.Errorf("the host agent has not left a pairing code: %w", err)
			continue
		}
		lan := addrs[0].Addr().String()
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res, err := pairing.PairAs(pctx, env.Hosts.CA(), pairAddr, code, []string{lan})
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if err := env.Hosts.Add(res.Hostname, lan, pairing.APIPort, res.Fingerprint); err != nil {
			return err
		}
		sc.Log.Info("host paired", "host", res.Hostname, "same machine", true, "address", lan)
		return env.waitForAgent(ctx, sc, res.Hostname)
	}
}
