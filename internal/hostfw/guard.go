package hostfw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// GuardTable is the guard's table in nftables. It is apart from Table, since it
// has to apply also when the host's firewall is open.
const GuardTable = "ec_guard"

// Guard closes the way past the web application firewall (ADR 0035): only the
// machines the conductor lists may connect to the web services' own addresses.
// Everyone else has to go through the web application firewall.
type Guard struct {
	// StatePath is the file where the addresses are saved between restarts.
	StatePath string
	// Run loads a ruleset; nil means nft -f -.
	Run func(ctx context.Context, ruleset string) error

	mu sync.Mutex
}

// Apply loads the saved guard, when the host agent starts.
func (g *Guard) Apply(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, err := os.ReadFile(g.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var c agentapi.Guard
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("%s: %w", g.StatePath, err)
	}
	return g.load(ctx, c)
}

// Set saves the guard and loads it. Without addresses it is taken away.
func (g *Guard) Set(ctx context.Context, c agentapi.Guard) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.load(ctx, c); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(g.StatePath, b, 0o600)
}

func (g *Guard) load(ctx context.Context, c agentapi.Guard) error {
	rules, err := guardRules(c)
	if err != nil {
		return err
	}
	run := g.Run
	if run == nil {
		run = nft
	}
	return run(ctx, rules)
}

// guardRules is the guard as a ruleset. The hook is before the containers'
// port forwarding, so that it sees the address the client asked for whether the
// service has the host's network or not.
func guardRules(c agentapi.Guard) (string, error) {
	for _, a := range append(append([]string{}, c.Addresses...), c.From...) {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is4() {
			return "", fmt.Errorf("the guard: %q is not an IPv4 address", a)
		}
	}
	rules := fmt.Sprintf("table inet %s\ndelete table inet %s\n", GuardTable, GuardTable)
	if len(c.Addresses) == 0 {
		return rules, nil
	}
	if len(c.From) == 0 {
		return "", errors.New("the guard: nobody could reach the services")
	}
	return rules + fmt.Sprintf(`table inet %s {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iif "lo" accept
		iifname "podman*" accept comment "the containers' own networks"
		ip daddr { %s } tcp dport 443 ip saddr != { %s } reject with tcp reset comment "only through the web application firewall"
	}
}
`, GuardTable, strings.Join(c.Addresses, ", "), strings.Join(c.From, ", ")), nil
}
