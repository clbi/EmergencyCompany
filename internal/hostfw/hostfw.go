// Package hostfw is the host's own firewall (ADR 0016): everything inbound is denied except
// the host agent's API, replies, ICMP, DHCP replies, traffic from the containers' own
// networks and the ports that the workloads with HostNetwork have said they
// need (agentapi.Workload.Inbound).
//
// A workload with HostNetwork that has not said which ports it needs
// leaves the firewall open, so that a new service never stops working
// because it lacks an opening. The mode shows in Status.
//
// The rules are in their own table (inet ec_vard) and do not affect
// the router's firewall service, which has its own tables for the border to
// the internet.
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

// APIPort is the host agent's API (pairing.APIPort), which is always let in.
const APIPort = 7443

// Table is the table in nftables.
const Table = "ec_vard"

// entry is what the firewall knows about a workload.
type entry struct {
	HostNetwork bool              `json:"hostNetwork"`
	Inbound     *agentapi.Inbound `json:"inbound,omitempty"`
}

// Firewall keeps the rules in step with the workloads.
type Firewall struct {
	// StatePath is the file where the workloads' ports are saved between restarts.
	StatePath string
	// Run loads a ruleset; nil means nft -f -.
	Run func(ctx context.Context, ruleset string) error
	// Conductor says that the conductor runs on the same machine (ADR 0023).
	// Then the GUI and the hosts' pairing announcements are also let in from
	// the company network (the bridge br0), as the conductor's own firewall
	// otherwise does.
	Conductor bool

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

// Apply loads the rules from the saved state, for example when
// the host agent starts.
func (f *Firewall) Apply(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	return f.applyLocked(ctx)
}

// Set saves a workload's ports and reloads the rules.
func (f *Firewall) Set(ctx context.Context, w agentapi.Workload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	f.entries[w.Name] = entry{HostNetwork: w.HostNetwork, Inbound: w.Inbound}
	return f.saveAndApplyLocked(ctx)
}

// Adopt takes in workloads that ran before the host got its firewall and
// therefore have not said which ports they need. The firewall then stays open
// until the conductor has restarted them with their ports. It is only done when
// there is no saved state.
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

// Remove forgets a workload and reloads the rules.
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

// Status says whether the firewall denies or stays open, and why.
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
	rules, open := ruleset(f.entries, f.Conductor)
	if len(open) > 0 {
		f.status = "open: " + strings.Join(open, ", ") + " has not declared its ports"
	} else {
		f.status = "denies everything inbound except declared ports"
	}
	run := f.Run
	if run == nil {
		run = nft
	}
	if err := run(ctx, rules); err != nil {
		f.status = "error: " + err.Error()
		return err
	}
	return nil
}

// Ruleset returns the ruleset for the workloads, and the names of the
// workloads that leave the firewall open.
func Ruleset(entries map[string]entry) (string, []string) {
	return ruleset(entries, false)
}

// ConductorPorts is what the conductor needs to let in on a machine that is
// also a host: the GUI, the Git server and the hosts' pairing
// announcements, as in
// firewall-conductor.nft.
const ConductorPorts = "\t\tiifname \"br0\" tcp dport 8080 accept comment \"the conductor's GUI\"\n" +
	"\t\tiifname \"br0\" tcp dport 8443 accept comment \"the conductor's Git server\"\n" +
	"\t\tiifname \"br0\" udp dport 7445 accept comment \"the hosts' pairing announcements to the conductor\"\n"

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
	// The table is created first so that delete succeeds also the first time.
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
		iifname "podman*" accept comment "the containers' own networks"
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
		b.WriteString(ConductorPorts)
	}
	b.WriteString("\t\tlimit rate 5/minute log prefix \"ec-firewall denied: \" level info\n\t}\n}\n")
	return b.String(), nil
}

func portKey(s string) int {
	var n int
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}
