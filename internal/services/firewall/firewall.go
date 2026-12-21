// Package firewall gör värden till router mellan företagets nät (LAN) och
// internet (WAN). Den lägger nftables-regler via netlink:
//
//   - Inkommande från WAN nekas, utom svar på egen trafik, ICMP, DHCP-svar
//     och de öppningar dirigenten bestämt (OpenPorts).
//   - Trafik från LAN ut mot WAN tillåts och NAT:as (masquerade).
//   - Trafik från WAN in mot LAN tillåts bara som svar eller via
//     portvidarebefordringar (Forwards).
//
// Övrig trafik på värden (mellan containrar, VM:ar och LAN) lämnas orörd så
// att brandväggen bara styr gränsen mot internet. Reglerna ligger kvar om
// tjänsten stannar, så att gränsen inte öppnas av misstag.
//
// IP-forwarding slås på av värdagenten (Workload.IPForward), eftersom
// /proc/sys är skrivskyddat i containern.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Config är tjänstens konfiguration.
type Config struct {
	// WAN är nätverkskortet mot internet, till exempel "enp1s0".
	WAN string `json:"wan"`
	// LAN är nätverkskortet mot företagets nät, till exempel "enp2s0".
	LAN string `json:"lan"`
	// LANAddress är routerns adress i LAN med prefix, till exempel
	// "10.20.0.1/24". Den sätts på LAN-kortet om den saknas. Nätet som NAT:as
	// räknas fram ur den.
	LANAddress string `json:"lanAddress"`
	// ServiceAddresses är fler adresser i LAN som sätts på LAN-kortet, för
	// tjänster med egen adress (till exempel id och chatt), utan prefix.
	ServiceAddresses []string `json:"serviceAddresses,omitempty"`
	// OpenPorts är tjänster på värden som ska nås från internet.
	OpenPorts []Port `json:"openPorts,omitempty"`
	// Forwards skickar vidare trafik från internet till en dator i LAN.
	Forwards []Forward `json:"forwards,omitempty"`
}

// Port är en öppning i brandväggen.
type Port struct {
	Proto string `json:"proto"` // "tcp" eller "udp"
	Port  uint16 `json:"port"`
}

// Forward är en portvidarebefordring från WAN till en adress i LAN.
type Forward struct {
	Proto string `json:"proto"`
	Port  uint16 `json:"port"`
	// To är mål i LAN, till exempel "10.20.0.10:443". Utan port används Port.
	To string `json:"to"`
}

var ifnameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)

// rules är en validerad konfiguration.
type rules struct {
	wan, lan string
	lanAddr  netip.Prefix
	extra    []netip.Prefix
	open     []Port
	forwards []forward
}

type forward struct {
	proto uint8
	port  uint16
	to    netip.AddrPort
}

func protoNum(p string) (uint8, error) {
	switch strings.ToLower(p) {
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	}
	return 0, fmt.Errorf("okänt protokoll %q, använd tcp eller udp", p)
}

func (c Config) validate() (rules, error) {
	var r rules
	var errs []error
	if !ifnameRE.MatchString(c.WAN) {
		errs = append(errs, fmt.Errorf("ogiltigt WAN-kort %q", c.WAN))
	}
	if !ifnameRE.MatchString(c.LAN) {
		errs = append(errs, fmt.Errorf("ogiltigt LAN-kort %q", c.LAN))
	}
	if c.WAN == c.LAN && c.WAN != "" {
		errs = append(errs, errors.New("WAN och LAN kan inte vara samma kort"))
	}
	p, err := netip.ParsePrefix(c.LANAddress)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Addr() == p.Masked().Addr() {
		errs = append(errs, fmt.Errorf("ogiltig LAN-adress %q, ange till exempel 10.20.0.1/24", c.LANAddress))
	}
	r.wan, r.lan, r.lanAddr = c.WAN, c.LAN, p
	for _, a := range c.ServiceAddresses {
		ad, err := netip.ParseAddr(a)
		if err != nil || !p.Masked().Contains(ad) || ad == p.Addr() || ad == p.Masked().Addr() {
			errs = append(errs, fmt.Errorf("tjänsteadressen %q ligger inte i LAN %s", a, p.Masked()))
			continue
		}
		r.extra = append(r.extra, netip.PrefixFrom(ad, p.Bits()))
	}
	for _, o := range c.OpenPorts {
		if _, err := protoNum(o.Proto); err != nil || o.Port == 0 {
			errs = append(errs, fmt.Errorf("ogiltig öppning %s/%d", o.Proto, o.Port))
			continue
		}
		r.open = append(r.open, Port{Proto: strings.ToLower(o.Proto), Port: o.Port})
	}
	for _, f := range c.Forwards {
		proto, err := protoNum(f.Proto)
		if err != nil || f.Port == 0 {
			errs = append(errs, fmt.Errorf("ogiltig vidarebefordring %s/%d", f.Proto, f.Port))
			continue
		}
		to, err := netip.ParseAddrPort(f.To)
		if err != nil {
			a, aerr := netip.ParseAddr(f.To)
			if aerr != nil {
				errs = append(errs, fmt.Errorf("ogiltigt mål %q för %s/%d", f.To, f.Proto, f.Port))
				continue
			}
			to = netip.AddrPortFrom(a, f.Port)
		}
		if !to.Addr().Is4() || !p.Contains(to.Addr()) {
			errs = append(errs, fmt.Errorf("målet %s ligger inte i LAN %s", to.Addr(), p.Masked()))
			continue
		}
		r.forwards = append(r.forwards, forward{proto: proto, port: f.Port, to: to})
	}
	return r, errors.Join(errs...)
}

// Service är brandväggs- och routertjänsten. Den behöver värdens nätverk och
// CAP_NET_ADMIN.
var Service = svc.Service{
	Name:        "firewall",
	Description: "brandvägg och router mellan LAN och internet (nftables)",
	Run: func(ctx context.Context, env *svc.Env) error {
		var cfg Config
		if err := env.Config(&cfg); err != nil {
			return err
		}
		r, err := cfg.validate()
		if err != nil {
			return err
		}
		for _, name := range []string{r.wan, r.lan} {
			if _, err := net.InterfaceByName(name); err != nil {
				return fmt.Errorf("nätverkskortet %s finns inte: %w", name, err)
			}
		}
		if err := ensureLANAddresses(r); err != nil {
			return fmt.Errorf("kunde inte sätta LAN-adress: %w", err)
		}
		if err := apply(r); err != nil {
			return fmt.Errorf("kunde inte lägga brandväggsregler: %w", err)
		}
		env.Log.Info("the firewall is active", "wan", r.wan, "lan", r.lan, "lanAddress", r.lanAddr.String(), "service_addresses", len(r.extra),
			"openings", len(r.open), "forwards", len(r.forwards))
		// systemd-networkd kan ta bort adresser den inte själv satt när den
		// konfigurerar om kortet, så LAN-adressen kontrolleras regelbundet.
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				env.Log.Info("the service is stopping, the rules remain")
				return nil
			case <-tick.C:
				if err := ensureLANAddresses(r); err != nil {
					env.Log.Warn("could not set the LAN address", "error", err)
				}
			}
		}
	},
}
