package hostfw

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func newFW(t *testing.T) (*Firewall, *string) {
	t.Helper()
	var last string
	return &Firewall{StatePath: filepath.Join(t.TempDir(), "brandvagg.json"), Run: func(_ context.Context, r string) error {
		last = r
		return nil
	}}, &last
}

func TestDeniesAllButDeclaredPorts(t *testing.T) {
	ctx := context.Background()
	f, last := newFW(t)
	if err := f.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(*last, "policy drop") || !strings.Contains(*last, "tcp dport { 7443 } accept") {
		t.Fatalf("utan arbetslaster ska bara API:t släppas in:\n%s", *last)
	}
	_ = f.Set(ctx, agentapi.Workload{Name: "dns", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: append(agentapi.TCP(53), agentapi.UDP(53)...)}})
	_ = f.Set(ctx, agentapi.Workload{Name: "ad", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: []agentapi.InboundPort{{Protocol: "tcp", Port: 49152, To: 65535}}}})
	_ = f.Set(ctx, agentapi.Workload{Name: "chat"}) // eget nät, påverkar inte
	for _, want := range []string{"tcp dport { 53, 7443, 49152-65535 } accept", "udp dport { 53, 68, 546 } accept", `iifname "podman*" accept`} {
		if !strings.Contains(*last, want) {
			t.Errorf("saknar %q:\n%s", want, *last)
		}
	}
	if f.Status() != "nekar allt in utom angivna portar" {
		t.Errorf("status %q", f.Status())
	}

	// Tillståndet finns kvar efter omstart.
	g := &Firewall{StatePath: f.StatePath, Run: f.Run}
	if err := g.Apply(ctx); err != nil || !strings.Contains(*last, "53, 7443") {
		t.Fatalf("tillståndet laddades inte: %v\n%s", err, *last)
	}
	if err := g.Remove(ctx, "dns"); err != nil || strings.Contains(*last, " 53,") {
		t.Fatalf("porten stängdes inte: %v\n%s", err, *last)
	}
}

func TestOpenWhenPortsUnknown(t *testing.T) {
	ctx := context.Background()
	f, last := newFW(t)
	_ = f.Set(ctx, agentapi.Workload{Name: "ny", HostNetwork: true})
	if strings.Contains(*last, "policy drop") || !strings.Contains(*last, "delete table inet ec_vard") {
		t.Fatalf("ska stå öppen:\n%s", *last)
	}
	if !strings.Contains(f.Status(), "ny har inte angett") {
		t.Errorf("status %q", f.Status())
	}
	_ = f.Set(ctx, agentapi.Workload{Name: "ny", HostNetwork: true, Inbound: &agentapi.Inbound{}})
	if !strings.Contains(*last, "policy drop") {
		t.Fatalf("ska neka när portarna är kända:\n%s", *last)
	}
}

func TestAdoptOnlyWithoutState(t *testing.T) {
	ctx := context.Background()
	f, last := newFW(t)
	f.Adopt([]string{"dns"})
	_ = f.Apply(ctx)
	if strings.Contains(*last, "policy drop") {
		t.Fatal("arbetslaster från före brandväggen ska hålla den öppen")
	}
	_ = f.Set(ctx, agentapi.Workload{Name: "dns", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: agentapi.UDP(53)}})
	g := &Firewall{StatePath: f.StatePath, Run: f.Run}
	g.Adopt([]string{"dns", "gammal"})
	_ = g.Apply(ctx)
	if !strings.Contains(*last, "policy drop") {
		t.Fatalf("med sparat tillstånd ska Adopt inte göra något:\n%s", *last)
	}
}

// Regeluppsättningen ska gå igenom nft:s syntaxkontroll.
func TestRulesetParses(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil || os.Geteuid() != 0 {
		t.Skip("kräver nft och root")
	}
	rules, _ := ruleset(map[string]entry{
		"ad":  {HostNetwork: true, Inbound: &agentapi.Inbound{Ports: append(agentapi.TCP(53, 88), agentapi.InboundPort{Protocol: "tcp", Port: 49152, To: 65535})}},
		"dns": {HostNetwork: true, Inbound: &agentapi.Inbound{Ports: append(agentapi.TCP(53), agentapi.UDP(53, 389)...)}},
	}, true)
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -c: %v: %s\n%s", err, out, rules)
	}
}

// På en maskin som också är dirigent släpps GUI:t och parningsannonserna in
// från företagets nät, men inte från internet (ADR 0023).
func TestDirigentOnSameMachine(t *testing.T) {
	entries := map[string]entry{"dns": {HostNetwork: true, Inbound: &agentapi.Inbound{Ports: agentapi.UDP(53)}}}
	plain, _ := Ruleset(entries)
	if strings.Contains(plain, "8080") {
		t.Fatalf("en vanlig värd ska inte släppa in GUI-porten:\n%s", plain)
	}
	rules, _ := ruleset(entries, true)
	for _, want := range []string{`iifname "br0" tcp dport 8080 accept`, `iifname "br0" udp dport 7445 accept`} {
		if !strings.Contains(rules, want) {
			t.Errorf("saknar %q:\n%s", want, rules)
		}
	}
	if strings.Index(rules, "8080") > strings.Index(rules, "limit rate") {
		t.Fatal("öppningen måste komma före loggraden")
	}
}

func TestValidate(t *testing.T) {
	for _, in := range []*agentapi.Inbound{
		{Ports: []agentapi.InboundPort{{Protocol: "sctp", Port: 1}}},
		{Ports: []agentapi.InboundPort{{Protocol: "tcp", Port: 0}}},
		{Ports: []agentapi.InboundPort{{Protocol: "tcp", Port: 70000}}},
		{Ports: []agentapi.InboundPort{{Protocol: "tcp", Port: 100, To: 50}}},
	} {
		if in.Validate() == nil {
			t.Errorf("%+v borde vara ogiltig", in.Ports)
		}
	}
	if (*agentapi.Inbound)(nil).Validate() != nil || (&agentapi.Inbound{Ports: agentapi.TCP(443)}).Validate() != nil {
		t.Error("giltiga portar avvisades")
	}
}
