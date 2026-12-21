package klient

// Datorernas VPN (ADR 0018): klienthanteringen lägger in varje dators
// publika nyckel i VPN-tjänsten och ger datorn tunnelns inställningar.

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

	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

// VPNConfig är var VPN-tjänstens API för datorerna finns.
type VPNConfig struct {
	// API är till exempel https://vpn.exempel.se:7444. Klienthanteringen
	// använder admin.crt och admin.key mot det.
	API string `json:"api"`
	// Domain är företagets domän, som datorerna slår upp genom tunneln.
	Domain string `json:"domain"`
}

// VPNService är VPN-tjänstens API för datorerna.
type VPNService interface {
	Put(ctx context.Context, id string, req vpn.ComputerRequest) (vpn.ComputerResponse, error)
	Delete(ctx context.Context, id string) error
}

// vpnRefresh är hur ofta en dators inställning hämtas igen, ifall
// VPN-tjänsten ändrats (till exempel adressen utifrån).
const vpnRefresh = 6 * time.Hour

// vpnFor ger datorns tunnel, eller nil om VPN saknas eller agenten är för
// gammal för att ha en nyckel. Nås inte VPN-tjänsten används det som
// senast gällde, så att en dator utanför kontoret inte tappar tunneln.
func (s *Server) vpnFor(ctx context.Context, c klientapi.Client, rep klientapi.Report) *klientapi.VPN {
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
	if err := s.Store.SetVPN(c.ID, &klientapi.ClientVPN{PublicKey: key, Settings: in, Updated: time.Now().UTC()}); err != nil {
		s.log().Warn("could not save the computer's VPN", "name", c.Hostname, "error", err)
	}
	if !cached {
		s.log().Info("the computer has a VPN tunnel", "name", c.Hostname, "address", in.Address)
	}
	return &in
}

// vpnSettings gör om VPN-tjänstens svar till datorns inställning. Kontoret
// känns igen på att klienthanteringen själv svarar på sin LAN-adress.
func (s *Server) vpnSettings(r vpn.ComputerResponse) klientapi.VPN {
	host := strings.TrimPrefix(strings.TrimPrefix(s.BaseURL, "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	in := klientapi.VPN{Address: r.Address, ServerPublicKey: r.ServerPublicKey, Endpoint: r.Endpoint,
		Routes: r.Routes, DNS: r.DNS, Domain: s.VPNDomain, Office: r.LAN}
	if s.IP != "" {
		in.Probe, in.ProbeName = s.IP+":443", host
	}
	return in
}

// VPNClient är VPNService över HTTPS.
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
		return fmt.Errorf("VPN-tjänsten svarade %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
