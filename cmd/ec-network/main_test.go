package main

import (
	"bufio"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/netconfig"
)

type fakeManager struct {
	cur, old netconfig.Network
	pending  bool
}

func (f *fakeManager) Current() (netconfig.Network, error) { return f.cur, nil }
func (f *fakeManager) NICs() ([]netconfig.NIC, error) {
	return []netconfig.NIC{{Name: "enp1s0"}, {Name: "enp2s0", Carrier: true}}, nil
}
func (f *fakeManager) Check(n netconfig.Network) error { return n.ValidateChange() }
func (f *fakeManager) Apply(_ context.Context, n netconfig.Network, _ time.Duration) error {
	f.old, f.cur, f.pending = f.cur, n, true
	return nil
}
func (f *fakeManager) Confirm() error { f.pending = false; return nil }
func (f *fakeManager) Revert(context.Context) error {
	f.cur, f.pending = f.old, false
	return nil
}
func (f *fakeManager) Pending() *netconfig.Pending {
	if !f.pending {
		return nil
	}
	return &netconfig.Pending{New: f.cur, Left: 100}
}

func TestMenu(t *testing.T) {
	start := netconfig.Network{Interface: "enp1s0", Address: netip.MustParsePrefix("10.20.0.2/24")}
	for _, c := range []struct{ name, input, want string }{
		{"swap the card, keep the rest", "1\n2\n\n\n\nYES\nyes\n", "10.20.0.2/24 on enp2s0, no gateway"},
		{"address, gateway and DNS", "1\n\nrubbish\n10.30.0.3/24\n10.30.0.1\n9.9.9.9\nYES\nYES\n", "10.30.0.3/24 on enp1s0, gateway 10.30.0.1, DNS 9.9.9.9"},
		{"go back", "1\n2\n\n\n\nYES\nno\n", start.String()},
		{"not sure", "1\n2\n\n\n\nno\n", start.String()},
		{"nothing changed", "1\n\n\n\n\n", start.String()},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out strings.Builder
			m := &fakeManager{cur: start}
			u := &ui{in: bufio.NewReader(strings.NewReader(c.input)), out: &out, m: m, addrs: func() []string { return nil }}
			if err := u.run(context.Background()); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if m.cur.String() != c.want || m.pending {
				t.Fatalf("%s (pending %v)\n%s", m.cur, m.pending, out.String())
			}
		})
	}
}
