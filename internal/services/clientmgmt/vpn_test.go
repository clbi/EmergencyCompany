//go:build !windows

package clientmgmt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientagent"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/vpn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type brokenVPN struct{}

func (brokenVPN) Put(context.Context, string, vpn.ComputerRequest) (vpn.ComputerResponse, error) {
	return vpn.ComputerResponse{}, errors.New("unreachable")
}
func (brokenVPN) Delete(context.Context, string) error { return errors.New("unreachable") }

// The computers are added to the VPN service at check-in and get the tunnel, and
// if they are blocked they are removed from the VPN (ADR 0018).
func TestComputerVPN(t *testing.T) {
	dir := t.TempDir()
	builtin := filepath.Join(dir, "windows")
	_ = os.MkdirAll(builtin, 0o755)
	_ = os.WriteFile(filepath.Join(builtin, WireGuardMSI), []byte("wireguard-msi"), 0o644)

	// The VPN service's API for the computers, with real storage.
	vstore, _ := vpn.OpenStore(filepath.Join(dir, "enheter.json"), netip.MustParsePrefix("10.99.0.1/22"))
	serverKey, _ := wgtypes.GeneratePrivateKey()
	settings := vpn.ClientSettings{ServerPublic: serverKey.PublicKey(), Endpoint: "vpn.exempel.se:51820", DNS: []string{"10.20.0.1"},
		Routes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/22"), netip.MustParsePrefix("10.20.0.0/24")},
		LAN:    []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}
	applied := 0
	vs := httptest.NewTLSServer(vpn.ComputerHandler(vstore, settings, func() error { applied++; return nil }, 5, nil))
	defer vs.Close()

	company, _ := pki.NewCA("Company CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("clients.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, _ := OpenStore(filepath.Join(dir, "klienter.json"), clientapi.Policy{})
	s := &Server{Store: store, CA: agentCA, Token: "token", CompanyCA: pki.EncodeCert(company.Cert), BuiltinDir: builtin,
		PackageDir: filepath.Join(dir, "paket"), IP: "10.20.0.17", VPNDomain: "exempel.se",
		VPN: &VPNClient{API: vs.URL, Client: vs.Client()}}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	adir := filepath.Join(dir, "agent")
	_ = clientagent.SaveConfig(adir, clientagent.Config{Server: ts.URL, Token: "token"})
	sim := &clientagent.Simulated{Dir: adir}
	a := &clientagent.Agent{Dir: adir, Sys: sim, Tunnel: clientagent.SimulatedTunnel{Sim: sim}, RootCAs: company.Pool(), Version: "test"}
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got clientapi.VPN
	b, err := os.ReadFile(filepath.Join(adir, "vpn.json"))
	if err != nil || json.Unmarshal(b, &got) != nil {
		t.Fatalf("the agent saved no VPN setting: %v", err)
	}
	want := clientapi.VPN{Address: "10.99.0.2", ServerPublicKey: serverKey.PublicKey().String(), Endpoint: "vpn.exempel.se:51820",
		Routes: []string{"10.99.0.0/22", "10.20.0.0/24"}, DNS: []string{"10.20.0.1"}, Domain: "exempel.se",
		Office: []string{"10.20.0.0/24"}, Probe: "10.20.0.17:443", ProbeName: "127.0.0.1"}
	if mustJSON(got) != mustJSON(want) {
		t.Fatalf("VPN:\n%s\nvill ha\n%s", mustJSON(got), mustJSON(want))
	}
	peers := vstore.List("")
	if len(peers) != 1 || !peers[0].Computer || applied != 1 {
		t.Fatalf("the computer in the VPN: %+v (%d)", peers, applied)
	}
	key, _ := os.ReadFile(filepath.Join(adir, "vpn.key"))
	if k, _ := wgtypes.ParseKey(string(key[:len(key)-1])); peers[0].PublicKey != k.PublicKey().String() {
		t.Fatal("wrong public key in the VPN")
	}

	// Windows gets WireGuard for Windows as a package.
	var in clientapi.Instructions
	c := store.Clients()[0]
	in.VPN = s.vpnFor(context.Background(), c, clientapi.Report{VPN: &clientapi.VPNStatus{PublicKey: peers[0].PublicKey}})
	if in.VPN == nil || applied != 1 {
		t.Fatalf("second time: %+v %d", in.VPN, applied)
	}
	if p := s.wireguardPackage(); p == nil || p.DetectFile != WireGuardExe || p.Args[0] != "DO_NOT_LAUNCH=1" {
		t.Fatalf("WireGuard-paketet: %+v", p)
	}
	st, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
	var simState struct {
		Installed []string `json:"installed"`
	}
	_ = json.Unmarshal(st, &simState)
	if len(simState.Installed) != 1 || simState.Installed[0] != "DO_NOT_LAUNCH=1" {
		t.Errorf("WireGuard was not installed on Windows: %v", simState.Installed)
	}

	// If the VPN service is not reachable the latest applies, even when it is time to ask again.
	s.VPN = brokenVPN{}
	c = store.Clients()[0]
	c.VPN.Updated = time.Now().Add(-7 * time.Hour)
	if v := s.vpnFor(context.Background(), c, clientapi.Report{VPN: &clientapi.VPNStatus{PublicKey: peers[0].PublicKey}}); v == nil || v.Address != "10.99.0.2" {
		t.Fatalf("without the VPN service: %+v", v)
	}
	// A new key without an answer gives no tunnel.
	if v := s.vpnFor(context.Background(), c, clientapi.Report{VPN: &clientapi.VPNStatus{PublicKey: "annan"}}); v != nil {
		t.Fatalf("new key without the VPN service: %+v", v)
	}

	// If the computer is blocked it is removed from the VPN.
	s.VPN = &VPNClient{API: vs.URL, Client: vs.Client()}
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(http.MethodDelete, admin.URL+"/v1/klienter/"+c.ID, nil)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("block: %v %v", err, resp)
	}
	if len(vstore.List("")) != 0 {
		t.Fatal("the blocked computer remains in the VPN")
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
