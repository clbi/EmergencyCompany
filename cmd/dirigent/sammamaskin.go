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

// sammaMaskin är det dirigenten behöver när den kör på samma maskin som
// värden (rollen dirigent-och-vard, ADR 0023).
type sammaMaskin struct {
	// CodePath är där värdagenten lägger parningskoden (roll.CodePath).
	CodePath string
	// NetworkFile är nätverksinställningen som installationsprogrammet
	// skrev, med maskinens adress i företagets nät.
	NetworkFile string
	// PairAddr är värdagentens parningsport på maskinen själv. Tom betyder
	// 127.0.0.1.
	PairAddr string
	// Bridge är bryggan mot företagets nät, för en maskin som fick sin
	// adress via DHCP.
	Bridge string
}

func newSammaMaskin(rollFil string) *sammaMaskin {
	if !roll.IsSammaMaskin(rollFil) {
		return nil
	}
	return &sammaMaskin{CodePath: roll.CodePath, NetworkFile: "/etc/systemd/network/10-ec.network", Bridge: "br0"}
}

// installedPrefixes läser adresserna (Address=) i en systemd-networkd-fil.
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

// Addrs är maskinens adresser i företagets nät: den installerade adressen,
// eller bryggans adresser om maskinen fick sin adress via DHCP. Routerns
// adress (.1) och tjänsternas adresser, som värden lägger på samma kort,
// räknas inte, så att planens kontroll av nätet inte tror att dirigenten
// har tagit dem.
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
		// Den första adressen är den maskinen fick via DHCP; de som
		// värden lägger till senare kommer efter.
		return []netip.Prefix{netip.PrefixFrom(ip.Unmap(), ones)}
	}
	return nil
}

// pairLocal parar ihop dirigenten med värdagenten på samma maskin. Koden
// hämtas från filen som värdagenten skriver, så teknikern behöver inte
// göra något. Värden registreras med maskinens adress i företagets nät,
// som planen använder för att föreslå LAN-kortet.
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
			// Efter två minuter får teknikern veta vad som hänger.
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
		sc.Log.Info("värd parad", "värd", res.Hostname, "samma maskin", true, "adress", lan)
		return env.waitForAgent(ctx, sc, res.Hostname)
	}
}
