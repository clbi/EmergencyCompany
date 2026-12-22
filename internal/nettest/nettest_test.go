package nettest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/pki"
)

// fakeNet is a machine with br0 and enp2s0 (WAN), and an internet on localhost.
type fakeNet struct {
	*Tester
	cards       []agentapi.Interface
	routes      []hostnet.Route
	nameservers []string
	gatewayDown bool
	// deadDNS and deadAddr do not answer.
	deadDNS, deadAddr map[string]bool
	web               http.HandlerFunc
	date              time.Time
	// stallTLS accepts connections on 443 but never answers.
	stallTLS bool
}

func (f *fakeNet) wan() *agentapi.Interface { return &f.cards[1] }

func newFake(t *testing.T) *fakeNet {
	t.Helper()
	f := &fakeNet{
		cards: []agentapi.Interface{
			{Name: "br0", Up: true, Addresses: []string{"10.20.0.2/24"}},
			{Name: "enp2s0", MAC: "52:54:00:00:00:02", Up: true, Addresses: []string{"192.168.1.40/24"}},
		},
		routes:      []hostnet.Route{{Iface: "enp2s0", Gateway: netip.MustParseAddr("192.168.1.1")}},
		nameservers: []string{"192.168.1.1"},
		deadDNS:     map[string]bool{}, deadAddr: map[string]bool{},
		date: time.Now(),
	}
	f.web = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", f.date.UTC().Format(http.TimeFormat))
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte("Microsoft Connect Test"))
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.web(w, r) }))
	t.Cleanup(web.Close)
	ca, err := pki.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueKeyPair("test", pki.Server, secureHosts, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	secure, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = secure.Close(), stalled.Close() })
	go func() {
		for {
			c, err := secure.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	f.Tester = &Tester{
		Cards:       func() ([]agentapi.Interface, error) { return f.cards, nil },
		Routes:      func() []hostnet.Route { return f.routes },
		Nameservers: func() []string { return f.nameservers },
		Neighbour:   func(context.Context, string, netip.Addr) bool { return !f.gatewayDown },
		Lookup: func(_ context.Context, server, _ string) ([]netip.Addr, error) {
			if f.deadDNS[server] || f.deadDNS["*"] {
				return nil, errors.New("no answer")
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
		},
		Dial: func(ctx context.Context, card, addr string) (net.Conn, error) {
			if card != "enp2s0" {
				t.Errorf("connected through %s", card)
			}
			if f.deadAddr[addr] || f.deadAddr["*"] {
				return nil, errors.New("connection refused")
			}
			to := secure.Addr().String()
			if strings.HasSuffix(addr, ":80") {
				to = web.Listener.Addr().String()
			} else if f.stallTLS {
				to = stalled.Addr().String()
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", to)
		},
		Now:     time.Now,
		Roots:   ca.Pool(),
		Timeout: 300 * time.Millisecond,
	}
	return f
}

func TestInternetTest(t *testing.T) {
	const okay, warn, fail, skip = agentapi.CheckOK, agentapi.CheckWarning, agentapi.CheckFailed, agentapi.CheckSkipped
	all := []agentapi.CheckState{okay, okay, okay, okay, okay, okay, okay, okay}
	with := func(changes map[int]agentapi.CheckState) []agentapi.CheckState {
		out := append([]agentapi.CheckState{}, all...)
		for i, s := range changes {
			out[i] = s
		}
		return out
	}
	stopAt := func(i int) []agentapi.CheckState {
		out := with(map[int]agentapi.CheckState{i: fail})
		for j := i + 1; j < len(out); j++ {
			out[j] = skip
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		change func(f *fakeNet)
		want   []agentapi.CheckState // cable, address, gateway, internet, dns, web, https, clock
		// at is the check whose detail and help must contain text.
		at   int
		text string
	}{
		{"works", func(*fakeNet) {}, all, 3, "answers"},
		{"card is gone", func(f *fakeNet) { f.cards = f.cards[:1] }, stopAt(0), 0, "USB network adapter"},
		{"cable in the wrong socket", func(f *fakeNet) {
			f.wan().NoCable = true
			f.cards = append(f.cards, agentapi.Interface{Name: "enp3s0", Up: true})
		}, stopAt(0), 0, "there is a cable with contact in enp3s0."},
		{"no DHCP", func(f *fakeNet) { f.wan().Addresses = []string{"169.254.3.4/16"} }, stopAt(1), 1, "52:54:00:00:00:02"},
		{"same network on both sides", func(f *fakeNet) { f.wan().Addresses = []string{"10.20.0.77/24"} }, stopAt(1), 1, "same network as br0"},
		{"no gateway", func(f *fakeNet) { f.routes = nil }, stopAt(2), 2, "no route to the internet"},
		{"another card is used", func(f *fakeNet) {
			f.routes = append([]hostnet.Route{{Iface: "enp3s0"}}, f.routes...)
		}, stopAt(2), 2, "through enp3s0 instead of enp2s0"},
		{"the provider's router is dead", func(f *fakeNet) { f.gatewayDown = true }, stopAt(2), 2, "192.168.1.1 does not answer"},
		{"a card without gateway address", func(f *fakeNet) { f.routes[0].Gateway = netip.Addr{}; f.gatewayDown = true }, all, 2, "straight out"},
		{"the provider is down", func(f *fakeNet) { f.deadAddr["*"], f.deadDNS["*"] = true, true },
			with(map[int]agentapi.CheckState{3: fail, 4: fail, 5: skip, 6: skip, 7: skip}), 3, "outage"},
		{"public addresses are blocked", func(f *fakeNet) {
			for _, a := range PublicAddresses {
				f.deadAddr[a] = true
			}
		}, with(map[int]agentapi.CheckState{3: warn}), 3, "blocks some addresses"},
		{"the provider's DNS is dead", func(f *fakeNet) { f.deadDNS["192.168.1.1"] = true }, with(map[int]agentapi.CheckState{4: fail}), 4, "no answer from the provider's DNS server"},
		{"one of two DNS servers is dead", func(f *fakeNet) {
			f.nameservers = []string{"192.0.2.1", "192.168.1.1"}
			f.deadDNS["192.0.2.1"] = true
		}, with(map[int]agentapi.CheckState{4: warn}), 4, "but not from 192.0.2.1"},
		{"no DNS from the provider", func(f *fakeNet) { f.nameservers = nil }, all, 4, "did not give any DNS server"},
		{"sign-in page", func(f *fakeNet) {
			f.web = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://login.hotel.example/", http.StatusFound)
			}
		}, with(map[int]agentapi.CheckState{5: fail, 7: skip}), 5, "http://login.hotel.example/"},
		{"HTTPS inspection", func(f *fakeNet) { f.Roots = x509.NewCertPool() }, with(map[int]agentapi.CheckState{6: fail}), 6, "HTTPS inspection"},
		{"wrong MTU", func(f *fakeNet) { f.stallTLS = true }, with(map[int]agentapi.CheckState{6: fail}), 6, "MTU"},
		{"the clock is wrong", func(f *fakeNet) { f.Now = func() time.Time { return time.Now().Add(-48 * time.Hour) } },
			with(map[int]agentapi.CheckState{6: fail, 7: warn}), 7, "48h0m slow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			tc.change(f)
			got := f.Run(context.Background(), "enp2s0").Checks
			if len(got) != len(tc.want) {
				t.Fatalf("%d checks", len(got))
			}
			for i, c := range got {
				if c.State != tc.want[i] {
					t.Errorf("%s: %s, want %s (%s)", c.ID, c.State, tc.want[i], c.Detail)
				}
				if (c.State == fail || c.State == warn) && len(c.Help) == 0 {
					t.Errorf("%s has no help", c.ID)
				}
			}
			if s := got[tc.at].Detail + "\n" + strings.Join(got[tc.at].Help, "\n"); !strings.Contains(s, tc.text) {
				t.Errorf("%q is missing in:\n%s", tc.text, s)
			}
		})
	}
}

func TestInARP(t *testing.T) {
	const table = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         52:54:00:aa:bb:cc     *        enp2s0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        enp2s0
`
	for addr, want := range map[string]bool{"192.168.1.1": true, "192.168.1.2": false, "192.168.1.3": false} {
		if got := inARP(strings.NewReader(table), "enp2s0", netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
	if inARP(strings.NewReader(table), "br0", netip.MustParseAddr("192.168.1.1")) {
		t.Error("found on the wrong card")
	}
}
