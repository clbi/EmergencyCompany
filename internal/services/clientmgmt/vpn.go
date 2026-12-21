package clientmgmt

// Client computers' VPN (ADR 0018): client management adds each computer's
// public key to the VPN service and gives the computer the tunnel's settings.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// VPNConfig is where the VPN service's API for the computers is.
type VPNConfig struct {
	// API is for example https://vpn.exempel.se:7444. Client management
	// uses admin.crt and admin.key against it.
	API string `json:"api"`
	// Domain is the company's domain, which the computers look up through the tunnel.
	Domain string `json:"domain"`
}

// VPNService is the VPN service's API for the computers.
type VPNService interface {
	Put(ctx context.Context, id string, req vpn.ComputerRequest) (vpn.ComputerResponse, error)
	Delete(ctx context.Context, id string) error
}

// vpnRefresh is how often a computer's setting is fetched again, in case
// the VPN service changed (for example the external address).
const vpnRefresh = 6 * time.Hour

// vpnFor gives the computer's tunnel, or nil if VPN is missing or the agent is too
// old to have a key. If the VPN service is not reachable, what last applied
// is used, so that a computer outside the office does not lose the tunnel.
func (s *Server) vpnFor(ctx context.Context, c clientapi.Client, rep clientapi.Report) *clientapi.VPN {
	if s.VPN == nil || rep.VPN == nil || rep.VPN.PublicKey == "" {
		return nil
	}
	key := rep.VPN.PublicKey
	cached := c.VPN != nil && c.VPN.PublicKey == key
	if cached && time.Since(c.VPN.Updated) < vpnRefresh {
		in := c.VPN.Settings
		return &in
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := s.VPN.Put(ctx, c.ID, vpn.ComputerRequest{Name: c.Hostname, PublicKey: key})
	if err != nil {
		s.log().Warn("could not add the computer to the VPN", "name", c.Hostname, "error", err)
		if cached {
			in := c.VPN.Settings
			return &in
		}
		return nil
	}
	in := s.vpnSettings(resp)
	if err := s.Store.SetVPN(c.ID, &clientapi.ClientVPN{PublicKey: key, Settings: in, Updated: time.Now().UTC()}); err != nil {
		s.log().Warn("could not save the computer's VPN", "name", c.Hostname, "error", err)
	}
	if !cached {
		s.log().Info("the computer has a VPN tunnel", "name", c.Hostname, "address", in.Address)
	}
	return &in
}

// vpnSettings turns the VPN service's answer into the computer's setting. The office
// is recognised by client management itself answering on its LAN address.
func (s *Server) vpnSettings(r vpn.ComputerResponse) clientapi.VPN {
	host := strings.TrimPrefix(strings.TrimPrefix(s.BaseURL, "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	in := clientapi.VPN{Address: r.Address, ServerPublicKey: r.ServerPublicKey, Endpoint: r.Endpoint,
		Routes: r.Routes, DNS: r.DNS, Domain: s.VPNDomain, Office: r.LAN}
	if s.IP != "" {
		in.Probe, in.ProbeName = s.IP+":443", host
	}
	return in
}

// VPNClient is VPNService over HTTPS.
type VPNClient struct {
	API    string
	Client *http.Client
}

// Put implementerar VPNService.
func (v *VPNClient) Put(ctx context.Context, id string, req vpn.ComputerRequest) (vpn.ComputerResponse, error) {
	var out vpn.ComputerResponse
	b, _ := json.Marshal(req)
	err := v.do(ctx, http.MethodPut, id, b, &out)
	return out, err
}

// Delete implementerar VPNService.
func (v *VPNClient) Delete(ctx context.Context, id string) error {
	return v.do(ctx, http.MethodDelete, id, nil, nil)
}

func (v *VPNClient) do(ctx context.Context, method, id string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(v.API, "/")+"/v1/datorer/"+id, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("the VPN service answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
