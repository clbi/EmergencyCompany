package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/phoneprofile"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/vpn"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

// capabilityDeps gives the capabilities in internal/conductor what they need
// from the conductor (issue #176).
type capabilityDeps struct{ env *Env }

func (d capabilityDeps) Site(ctx context.Context, sc *plan.StepContext) (*conductor.Site, error) {
	return d.env.site(ctx, sc, true)
}

func (d capabilityDeps) CompanyCA() ([]byte, error) {
	b, _, err := d.env.companyCA()
	return b, err
}

func (d capabilityDeps) CompanyCert(ctx context.Context, s *conductor.Site, name string, names ...string) (string, string, error) {
	return d.env.companyCert(ctx, s, name, names...)
}

func (d capabilityDeps) Secret(name string) (string, error) {
	return d.env.Secrets.get(name, conductor.RandomSecret)
}

func (d capabilityDeps) ClientSecret(app string) (string, error) { return d.env.clientSecret(app) }

func (d capabilityDeps) Deploy(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) error {
	return d.env.deployOnly(ctx, sc, s, w)
}

func (d capabilityDeps) WaitHealthy(ctx context.Context, s *conductor.Site, workload, what, url string, limit time.Duration) error {
	_, err := d.env.waitHealthy(ctx, s, workload, what, url, limit)
	return err
}

func (d capabilityDeps) VaultPut(ctx context.Context, s *conductor.Site, path string, e vault.Entry) error {
	return d.env.vaultPut(ctx, s, path, e)
}

func (d capabilityDeps) Hosts() []string {
	var out []string
	for _, h := range d.env.Hosts.List() {
		out = append(out, h.Name)
	}
	return out
}

func (d capabilityDeps) HostClient(name string) (*agentapi.Client, error) {
	return d.env.Hosts.Client(name)
}

func (d capabilityDeps) Image(name string) string { return d.env.Images[name] }

func (d capabilityDeps) SecretValue(name string) string { return d.env.Secrets.value(name) }

func (d capabilityDeps) SetSecret(name, value string) (string, error) {
	return d.env.Secrets.set(name, value)
}

func (d capabilityDeps) CompanyClient(s *conductor.Site) (*http.Client, error) {
	return d.env.companyClient(s)
}

func (d capabilityDeps) UpdateDNS(ctx context.Context, sc *plan.StepContext) error {
	return d.env.dns(ctx, sc)
}

func (d capabilityDeps) Directory() (useradmin.Directory, error) { return d.env.Katalog.Directory() }

// Company is what the phone profiles say about the company, once the VPN is running.
func (d capabilityDeps) Company() (phoneprofile.Company, error) {
	if !d.env.stepDone("vpn") {
		return phoneprofile.Company{}, errors.New("phone profiles can be made when the step VPN (WireGuard) is done")
	}
	a := d.env.Answers()
	c := phoneprofile.Company{Name: strings.TrimSpace(a["foretag.namn"]), Domain: strings.ToLower(strings.TrimSpace(a["foretag.doman"]))}
	if ssid := strings.TrimSpace(a["wifi.ssid"]); ssid != noWifi && d.env.stepDone("radius") {
		c.SSID = ssid
	}
	return c, nil
}

func (d capabilityDeps) User(ctx context.Context, uid string) (ldap.User, error) {
	dir, err := d.env.Katalog.Directory()
	if err != nil {
		return ldap.User{}, err
	}
	us, err := dir.Users(ctx)
	if err != nil {
		return ldap.User{}, err
	}
	for _, u := range us {
		if u.UID == uid {
			return u, nil
		}
	}
	return ldap.User{}, errors.New("there is no user " + uid)
}

func (d capabilityDeps) Devices(ctx context.Context) ([]vpn.UserDevice, error) {
	var out []vpn.UserDevice
	err := d.env.adminCall(ctx, http.MethodGet, vpnAdmin, "/v1/enheter", nil, &out)
	return out, err
}

func (d capabilityDeps) AddDevice(ctx context.Context, dev vpn.UserDevice) (vpn.UserDeviceResponse, error) {
	var out vpn.UserDeviceResponse
	err := d.env.adminCall(ctx, http.MethodPost, vpnAdmin, "/v1/enheter", dev, &out)
	return out, err
}

func (d capabilityDeps) RemoveDevice(ctx context.Context, id string) error {
	return d.env.adminCall(ctx, http.MethodDelete, vpnAdmin, "/v1/enheter/"+url.PathEscape(id), nil, nil)
}
