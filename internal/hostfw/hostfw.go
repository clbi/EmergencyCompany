// Package hostfw är värdens egen brandvägg (ADR 0016): allt in nekas utom
// värdagentens API, svar, ICMP, DHCP-svar, trafik från containrarnas egna
// nät och de portar som arbetslasterna med HostNetwork har sagt att de
// behöver (agentapi.Workload.Inbound).
//
// En arbetslast med HostNetwork som inte har sagt vilka portar den behöver
// gör att brandväggen står öppen, så att en ny tjänst aldrig slutar fungera
// för att den saknar en öppning. Läget syns i Status.
//
// Reglerna ligger i en egen tabell (inet ec_vard) och påverkar inte
// routerns brandväggstjänst, som har sina egna tabeller för gränsen mot
// internet.
package hostfw

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// APIPort är värdagentens API (pairing.APIPort), som alltid släpps in.
const APIPort = 7443

// Table är tabellen i nftables.
const Table = "ec_vard"

// entry är det brandväggen vet om en arbetslast.
type entry struct {
	HostNetwork bool              `json:"hostNetwork"`
	Inbound     *agentapi.Inbound `json:"inbound,omitempty"`
}

// Firewall håller reglerna i takt med arbetslasterna.
type Firewall struct {
	// StatePath är filen där arbetslasternas portar sparas mellan omstarter.
	StatePath string
	// Run laddar en regeluppsättning; nil betyder nft -f -.
	Run func(ctx context.Context, ruleset string) error
	// Dirigent säger att dirigenten kör på samma maskin (ADR 0023). Då
	// släpps också GUI:t och värdarnas parningsannonser in från företagets
	// nät (bryggan br0), som dirigentens egen brandvägg annars gör.
	Dirigent bool

	mu      sync.Mutex
	loaded  bool
	entries map[string]entry
	status  string
}

func nft(ctx context.Context, ruleset string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (f *Firewall) loadLocked() {
	if f.loaded {
		return
	}
	f.loaded = true
	f.entries = map[string]entry{}
	if b, err := os.ReadFile(f.StatePath); err == nil {
		_ = json.Unmarshal(b, &f.entries)
	}
}

// Apply laddar reglerna enligt det sparade tillståndet, till exempel när
// värdagenten startar.
func (f *Firewall) Apply(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	return f.applyLocked(ctx)
}

// Set sparar en arbetslasts portar och laddar om reglerna.
func (f *Firewall) Set(ctx context.Context, w agentapi.Workload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	f.entries[w.Name] = entry{HostNetwork: w.HostNetwork, Inbound: w.Inbound}
	return f.saveAndApplyLocked(ctx)
}

// Adopt tar med arbetslaster som körde innan värden fick sin brandvägg och
// därför inte har sagt vilka portar de behöver. Brandväggen står då öppen
// tills dirigenten har startat om dem med sina portar. Det görs bara när
// det inte finns något sparat tillstånd.
func (f *Firewall) Adopt(names []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loaded {
		return
	}
	f.loadLocked()
	if _, err := os.Stat(f.StatePath); err == nil {
		return
	}
	for _, n := range names {
		f.entries[n] = entry{HostNetwork: true}
	}
}

// Remove glömmer en arbetslast och laddar om reglerna.
func (f *Firewall) Remove(ctx context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	if _, ok := f.entries[name]; !ok {
		return nil
	}
	delete(f.entries, name)
	return f.saveAndApplyLocked(ctx)
}

// Status säger om brandväggen nekar eller står öppen, och varför.
func (f *Firewall) Status() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *Firewall) saveAndApplyLocked(ctx context.Context) error {
	b, _ := json.MarshalIndent(f.entries, "", "  ")
	if err := os.WriteFile(f.StatePath, b, 0o600); err != nil {
		return err
	}
	return f.applyLocked(ctx)
}

func (f *Firewall) applyLocked(ctx context.Context) error {
	rules, open := ruleset(f.entries, f.Dirigent)
	if len(open) > 0 {
		f.status = "öppen: " + strings.Join(open, ", ") + " har inte angett sina portar"
	} else {
		f.status = "nekar allt in utom angivna portar"
	}
	run := f.Run
	if run == nil {
		run = nft
	}
	if err := run(ctx, rules); err != nil {
		f.status = "fel: " + err.Error()
		return err
	}
	return nil
}

// Ruleset ger regeluppsättningen för arbetslasterna, och namnen på de
// arbetslaster som gör att brandväggen står öppen.
func Ruleset(entries map[string]entry) (string, []string) {
	return ruleset(entries, false)
}

// DirigentPorts är det dirigenten behöver släppa in på en maskin som också
// är värd: GUI:t och värdarnas parningsannonser, som i
// brandvagg-dirigent.nft.
const DirigentPorts = "\t\tiifname \"br0\" tcp dport 8080 accept comment \"dirigentens GUI\"\n" +
	"\t\tiifname \"br0\" udp dport 7445 accept comment \"värdarnas parningsannonser till dirigenten\"\n"

func ruleset(entries map[string]entry, dirigent bool) (string, []string) {
	var open []string
	ports := map[string]map[string]bool{"tcp": {fmt.Sprint(APIPort): true}, "udp": {"68": true, "546": true}}
	for name, e := range entries {
		if !e.HostNetwork {
			continue
		}
		if e.Inbound == nil {
			open = append(open, name)
			continue
		}
		for _, p := range e.Inbound.Ports {
			v := fmt.Sprint(p.Port)
			if p.To > p.Port {
				v += "-" + fmt.Sprint(p.To)
			}
			ports[p.Protocol][v] = true
		}
	}
	sort.Strings(open)
	var b strings.Builder
	// Tabellen skapas först så att delete lyckas även första gången.
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", Table, Table)
	if len(open) > 0 {
		return b.String(), open
	}
	fmt.Fprintf(&b, `table inet %s {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		meta l4proto { icmp, ipv6-icmp } accept
		iifname "podman*" accept comment "containrarnas egna nät"
`, Table)
	for _, proto := range []string{"tcp", "udp"} {
		list := make([]string, 0, len(ports[proto]))
		for p := range ports[proto] {
			list = append(list, p)
		}
		sort.Slice(list, func(i, j int) bool { return portKey(list[i]) < portKey(list[j]) })
		fmt.Fprintf(&b, "\t\t%s dport { %s } accept\n", proto, strings.Join(list, ", "))
	}
	if dirigent {
		b.WriteString(DirigentPorts)
	}
	b.WriteString("\t\tlimit rate 5/minute log prefix \"ec-brandvagg nekad: \" level info\n\t}\n}\n")
	return b.String(), nil
}

func portKey(s string) int {
	var n int
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}
