package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostagent"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
)

func TestInternetPage(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fp := &fakePlan{answers: map[string]string{}, done: map[string]bool{}}
	env := &Env{Hosts: reg, StateDir: t.TempDir(), Plan: fp}
	var dnsErr error
	// Attempts that lost the race can still be running when the next test starts.
	var noDial atomic.Bool
	probe := &lanProbe{
		lookup: func(_ context.Context, server, _ string) ([]netip.Addr, error) {
			if server != "10.20.0.1" {
				t.Errorf("asked %s", server)
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, dnsErr
		},
		dial: func(context.Context, string) error {
			if noDial.Load() {
				return errors.New("timeout")
			}
			return nil
		},
		routes: func() []hostnet.Route {
			return []hostnet.Route{{Iface: "eth0", Gateway: netip.MustParseAddr("10.20.0.1")}}
		},
	}
	h := env.internetAPI(probe)
	call := func(method, path, body string, out any) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
			}
		}
		return rec.Code, rec.Body.String()
	}

	var v internetView
	if c, _ := call("GET", "/api/internet", "", &v); c != 200 || !strings.Contains(v.Note, "Pair the host") {
		t.Fatalf("without a host: %d %+v", c, v)
	}
	if c, _ := call("POST", "/api/internet", "{}", nil); c != 409 {
		t.Fatalf("test without a host: %d", c)
	}

	rt := &logRuntime{w: map[string]agentapi.WorkloadStatus{
		"brandvagg": {Name: "brandvagg", State: agentapi.Running}, "dns": {Name: "dns", State: agentapi.Running}}}
	state := agentapi.CheckOK
	tested := ""
	// Hosts in tests have no address, so the LAN card is known from the answer.
	fp.answers[conductor.QLAN] = "br0 (10.20.0.2/24)"
	fp.answers[conductor.QSubnet] = "10.20.0.0/24"
	hoststest.Pair(t, reg, "router", rt, func() agentapi.HostInfo {
		return agentapi.HostInfo{Interfaces: []agentapi.Interface{
			{Name: "br0", Addresses: []string{"10.20.0.2/24"}}, {Name: "enp2s0", NoCable: true},
			{Name: "enp3s0", Addresses: []string{"192.168.1.4/24"}, DefaultRoute: true}}}
	}, hostagent.WithInternetTest(func(_ context.Context, wan string) agentapi.InternetTest {
		tested = wan
		return agentapi.InternetTest{Checks: []agentapi.InternetCheck{{ID: "internet", State: state}, {ID: "dns", State: state}}}
	}))
	v = internetView{}
	call("GET", "/api/internet", "", &v)
	if len(v.Cards) != 2 || v.WAN != "enp3s0" || !strings.Contains(v.Cards[0].Label, "no cable") {
		t.Fatalf("cards: %+v", v)
	}

	test := func(wan string) map[string]internetCheck {
		t.Helper()
		var r internetResult
		if c, b := call("POST", "/api/internet", `{"wan":"`+wan+`"}`, &r); c != 200 {
			t.Fatalf("%d %s", c, b)
		}
		out := map[string]internetCheck{}
		for _, c := range r.Checks {
			out[c.ID] = c
		}
		return out
	}
	// Before the router is set up only the host is tested.
	if r := test("enp2s0"); len(r) != 2 || tested != "enp2s0" {
		t.Fatalf("%+v on %s", r, tested)
	}
	fp.done["router"], fp.done["dns"] = true, true
	fp.answers[conductor.QWAN] = "enp3s0 (192.168.1.4/24)"
	if r := test(""); tested != "enp3s0" || r["router"].State != agentapi.CheckOK || r["company-dns"].State != agentapi.CheckOK {
		t.Fatalf("%+v on %s", r, tested)
	}
	// Another card than the router's says nothing about the way through it.
	if r := test("enp2s0"); len(r) != 2 {
		t.Fatalf("%+v", r)
	}
	// After a change of provider the company's DNS asks the old one's servers.
	dnsErr = errors.New("SERVFAIL")
	if r := test("enp3s0"); r["company-dns"].State != agentapi.CheckFailed || r["company-dns"].Fix != fixDNS {
		t.Fatalf("%+v", r)
	}
	if c, _ := call("POST", "/api/internet/dns", "", nil); c != 202 || !slices.Equal(fp.reran, []string{"dns"}) {
		t.Fatalf("%d %v", c, fp.reran)
	}
	noDial.Store(true)
	if r := test("enp3s0"); r["router"].State != agentapi.CheckFailed || len(r["router"].Help) == 0 {
		t.Fatalf("%+v", r)
	}
	env.SameMachine = &sameMachine{}
	if r := test("enp3s0"); r["router"].State != agentapi.CheckSkipped {
		t.Fatalf("%+v", r)
	}
	// Without internet on the host the rest is not blamed.
	state = agentapi.CheckFailed
	if r := test("enp3s0"); r["router"].State != agentapi.CheckSkipped || r["company-dns"].State != agentapi.CheckSkipped {
		t.Fatalf("%+v", r)
	}
	rt.w["brandvagg"] = agentapi.WorkloadStatus{Name: "brandvagg", State: agentapi.Stopped}
	if r := test("enp3s0"); r["router"].State != agentapi.CheckFailed || !strings.Contains(r["router"].Detail, "stopped") {
		t.Fatalf("%+v", r)
	}
}

// A host agent from before the test existed gives an error that says so.
func TestInternetOldHost(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hoststest.Pair(t, reg, "router", &logRuntime{w: map[string]agentapi.WorkloadStatus{}}, nil)
	env := &Env{Hosts: reg}
	if _, err := env.testInternet(context.Background(), nil, "router", "eth0"); !errors.Is(err, agentapi.ErrUnknownCall) {
		t.Fatalf("%v", err)
	}
}
