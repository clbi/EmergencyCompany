package netconfig

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func static(card, addr, gw string, dns ...string) Network {
	n := Network{Interface: card, Address: netip.MustParsePrefix(addr)}
	if gw != "" {
		n.Gateway = netip.MustParseAddr(gw)
	}
	for _, d := range dns {
		n.DNS = append(n.DNS, netip.MustParseAddr(d))
	}
	return n
}

// What the installer writes is what is read back.
func TestFilesRoundTrip(t *testing.T) {
	for _, host := range []bool{true, false} {
		for _, n := range []Network{
			static("enp1s0", "10.20.0.2/24", ""),
			static("", "10.20.0.3/24", "10.20.0.1", "10.20.0.1", "9.9.9.9"),
			{Interface: "enp2s0", DHCP: true},
			{DHCP: true},
		} {
			dir := t.TempDir()
			for f, c := range n.Files(host) {
				_ = os.WriteFile(filepath.Join(dir, f), []byte(c), 0o644)
			}
			got, err := Read(dir, host)
			if err != nil || !got.Equal(n) {
				t.Errorf("host %v: wrote %v, read %v (%v)", host, n, got, err)
			}
		}
	}
}

func TestValidateChange(t *testing.T) {
	ok := []Network{static("a", "10.20.0.2/24", ""), static("a", "192.168.1.5/24", "192.168.1.1", "9.9.9.9"), {DHCP: true}}
	bad := []Network{{}, static("a", "10.20.0.0/24", ""), static("a", "10.20.0.255/24", ""), static("a", "8.8.8.8/24", ""),
		static("a", "10.20.0.2/24", "10.30.0.1"), static("a", "10.20.0.2/24", "10.20.0.2"), static("a", "10.20.0.2/32", ""), static("a/b", "10.20.0.2/24", "")}
	for _, n := range ok {
		if err := n.ValidateChange(); err != nil {
			t.Errorf("%v: %v", n, err)
		}
	}
	for _, n := range bad {
		if n.ValidateChange() == nil {
			t.Errorf("%v was accepted", n)
		}
	}
}

type machine struct {
	*Manager
	boot    string
	up      time.Duration
	reloads int
	fail    error
}

func newMachine(t *testing.T) *machine {
	dir := t.TempDir()
	m := &machine{boot: "a"}
	m.Manager = &Manager{Dir: filepath.Join(dir, "network"), State: filepath.Join(dir, "pending.json"), Host: true, Sys: filepath.Join(dir, "sys"),
		Reload: func(context.Context) error { m.reloads++; return m.fail },
		Clock:  func() (string, time.Duration) { return m.boot, m.up }}
	for _, c := range []string{"enp1s0", "enp2s0"} {
		_ = os.MkdirAll(filepath.Join(m.Sys, "class", "net", c, "device"), 0o755)
	}
	_ = os.MkdirAll(m.Dir, 0o755)
	if err := m.write(before.Files(true)); err != nil {
		t.Fatal(err)
	}
	return m
}

var (
	before = static("enp1s0", "10.20.0.2/24", "")
	after  = static("enp2s0", "10.30.0.2/24", "")
)

func (m *machine) is(t *testing.T, want Network) {
	t.Helper()
	if n, err := m.Current(); err != nil || !n.Equal(want) {
		t.Fatalf("the settings are %v (%v), want %v", n, err, want)
	}
}

func TestConfirm(t *testing.T) {
	m, ctx := newMachine(t), context.Background()
	if err := m.Apply(ctx, after, time.Minute); err != nil {
		t.Fatal(err)
	}
	m.is(t, after)
	if p := m.Pending(); p == nil || p.Left != 60 || m.reloads != 1 {
		t.Fatalf("%+v, %d reloads", p, m.reloads)
	}
	if err := m.Apply(ctx, before, time.Minute); !errors.Is(err, ErrPending) {
		t.Fatalf("a second change: %v", err)
	}
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	m.up = time.Hour
	if err := m.revert(ctx, true); !errors.Is(err, ErrNotPending) {
		t.Fatal(err)
	}
	m.is(t, after)
}

// Without a confirmation the old settings come back, after the time is up or a restart.
func TestExpires(t *testing.T) {
	for name, later := range map[string]func(*machine){
		"time":    func(m *machine) { m.up = 61 * time.Second },
		"restart": func(m *machine) { m.boot = "b" },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			ctx, cancel := context.WithCancel(context.Background())
			if err := m.Apply(ctx, after, time.Minute); err != nil {
				t.Fatal(err)
			}
			if err := m.revert(ctx, true); err != nil {
				t.Fatal(err)
			}
			m.is(t, after) // not yet
			later(m)
			if err := m.Confirm(); !errors.Is(err, ErrNotPending) {
				t.Fatalf("confirmed too late: %v", err)
			}
			done := make(chan struct{})
			go func() { m.Watch(ctx); close(done) }()
			for end := time.Now().Add(5 * time.Second); m.Pending() != nil && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			<-done
			m.is(t, before)
			if m.reloads != 2 {
				t.Fatalf("%d reloads", m.reloads)
			}
		})
	}
}

func TestApplyRefusesAndRestores(t *testing.T) {
	m, ctx := newMachine(t), context.Background()
	if err := m.Apply(ctx, static("enp9s0", "10.20.0.2/24", ""), time.Minute); err == nil {
		t.Fatal("a card that does not exist was accepted")
	}
	if m.reloads != 0 {
		t.Fatal("something was changed")
	}
	m.fail = errors.New("no networkd")
	if err := m.Apply(ctx, after, time.Minute); err == nil {
		t.Fatal("the error disappeared")
	}
	m.is(t, before)
	// The way back stays until it has worked.
	if m.Pending() == nil {
		t.Fatal("the way back is gone although networkd did not answer")
	}
	m.fail = nil
	if err := m.Revert(ctx); err != nil || m.Pending() != nil {
		t.Fatal(err)
	}
}
