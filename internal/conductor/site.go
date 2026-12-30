// Package conductor holds what the conductor's capabilities share: the
// company's address plan and service names, and the site a plan step deploys
// on. The capabilities are in the packages below it; cmd/dirigent wires them
// together (issue #176).
package conductor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// AdminGroup is the directory group that may sign in to the conductor and
// administer the services.
const AdminGroup = "admins"

// RandomSecret makes a secret for Secrets.
func RandomSecret() (string, error) { return vault.RandomSecret(), nil }

// AddressPlan is the addresses in the new network.
type AddressPlan struct {
	Subnet     netip.Prefix
	Router     netip.Addr // the first address, gateway, DNS and NTP
	RangeStart netip.Addr
	RangeEnd   netip.Addr
	// Services are own addresses for the services (id, chat, vault, vpn, pki,
	// soc, files, backup, cccp and more), below the DHCP range. The router puts them on the LAN card.
	Services map[ServiceName]netip.Addr
}

// ServiceName is a service's name in the company's domain (for example
// vault.contoso.se), which also has its own address.
type ServiceName string

const (
	SvcID      ServiceName = "id"
	SvcChat    ServiceName = "chat"
	SvcVault   ServiceName = "vault"
	SvcVPN     ServiceName = "vpn"
	SvcPKI     ServiceName = "pki"
	SvcSOC     ServiceName = "soc"
	SvcDeploy  ServiceName = "deploy"
	SvcAD      ServiceName = "ad"
	SvcClients ServiceName = "clients"
	SvcFiles   ServiceName = "files"
	SvcBackup  ServiceName = "backup"
	SvcCCCP    ServiceName = "cccp"
	// SvcIntranet is the staff's start page with the contact list.
	SvcIntranet ServiceName = "intranet"
	// SvcMail is the company's own mail server and webmail (ADR 0032). The name
	// is only in the DNS when the company has chosen it, so that it does not
	// hide a mail server somewhere else.
	SvcMail ServiceName = "mail"
	// SvcWAF is the web application firewall in front of the web services and
	// the own apps (ADR 0035), whose names go to its address.
	SvcWAF ServiceName = "waf"
	// SvcGit is a name on the conductor's address, not an own address: the
	// conductor is the environment repo's Git server (ADR 0045).
	SvcGit ServiceName = "git"
	// SvcRadius is a name on the router's address, not an own address.
	SvcRadius ServiceName = "radius"
)

// OldNames are Swedish names that still work, since computers have them saved:
// the client agent the address it checks in with, and users the drives they
// have mapped (ADR 0053).
var OldNames = map[ServiceName]ServiceName{SvcClients: "klient", SvcFiles: "filer"}

// ServiceNames are the services with their own address, in order from .10.
// The order must not change: it gives the addresses.
var ServiceNames = []ServiceName{SvcID, SvcChat, SvcVault, SvcVPN, SvcPKI, SvcSOC, SvcDeploy, SvcAD, SvcClients, SvcFiles, SvcBackup, SvcCCCP, SvcIntranet, SvcMail, SvcWAF}

// PlanAddresses works out the addresses in subnet. The router gets the first address.
// DHCP hands out .100–.249 in a /24 and the equivalent in larger networks; in
// smaller networks the upper half. The addresses below the DHCP range are for servers.
func PlanAddresses(s string) (AddressPlan, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is4() {
		return AddressPlan{}, errors.New("enter an IPv4 network with prefix, for example 10.20.0.0/24")
	}
	if p.Bits() < 16 || p.Bits() > 27 {
		return AddressPlan{}, errors.New("the network must be between /16 and /27")
	}
	if !p.Addr().IsPrivate() {
		return AddressPlan{}, errors.New("use a private network (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)")
	}
	p = p.Masked()
	hosts := uint32(1)<<(32-p.Bits()) - 2
	start, end := uint32(100), uint32(249)
	if hosts < 250 {
		start, end = hosts/2+1, hosts
	}
	// The services' addresses must not end up in the DHCP range in small networks.
	if first := uint32(10 + len(ServiceNames)); start < first {
		start = first
	}
	base := p.Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	at := func(off uint32) netip.Addr {
		v := n + off
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	ap := AddressPlan{Subnet: p, Router: at(1), RangeStart: at(start), RangeEnd: at(end), Services: map[ServiceName]netip.Addr{}}
	for i, n := range ServiceNames {
		ap.Services[n] = at(uint32(10 + i))
	}
	return ap, nil
}

// Site is what a plan step needs to know about the company and the host it
// deploys on.
type Site struct {
	Company string
	Domain  string
	Addr    AddressPlan
	WAN     string
	LAN     string

	// Host is the host the step deploys on: the router, or the host that
	// company.yaml places the step's service on (ADR 0024).
	Host   string // the host's name
	HostIP string // the address the conductor reaches the host on
	Info   agentapi.HostInfo
	Client *agentapi.Client
	// RouterHost and RouterIP are the router, the first paired host, where
	// the directory and the other network services run.
	RouterHost string
	RouterIP   string
}

// Name is the service's name in the company's domain.
func (s *Site) Name(n ServiceName) string { return string(n) + "." + s.Domain }

// Svc is the service's own address.
func (s *Site) Svc(n ServiceName) string { return s.Addr.Services[n].String() }

// Issuer is the sign-in service's address (OIDC issuer).
func (s *Site) Issuer() string { return "https://" + s.Name(SvcID) }

// Realm is the AD domain, a subdomain of the company's domain.
func (s *Site) Realm() string { return "ad." + s.Domain }

// Hosts are the names of the services the containers need to reach, because
// the host's own DNS does not know the company's domain.
func (s *Site) Hosts(names ...ServiceName) map[string]string {
	m := map[string]string{}
	for _, n := range names {
		m[s.Name(n)] = s.Svc(n)
	}
	return m
}

// WithTLS adds a service's certificate (tls.crt, tls.key) and, when ca is
// not empty, the CA it trusts (ca.crt) to its files.
func WithTLS(files map[string]string, crt, key, ca string) map[string]string {
	files["tls.crt"], files["tls.key"] = crt, key
	if ca != "" {
		files["ca.crt"] = ca
	}
	return files
}

// MustJSON is v as JSON, for a service's config.json.
func MustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// The IDs of the plan's questions that the conductor reads outside the step
// that asks them. They are stored in plan.json and the environment repo.
const (
	QCompanyName = "company.name"
	QDomain      = "company.domain"
	QSubnet      = "network.subnet"
	QWAN         = "network.wan"
	QLAN         = "network.lan"
	QWindowsJoin = "windows.join"
	// QUbuntuDownload is whether Ubuntu is installed over the network.
	QUbuntuDownload = "ubuntu.download"
)

// Answer fetches a saved answer. The steps depend on the steps that asked the
// question, so the answer always exists.
func Answer(ctx context.Context, sc *plan.StepContext, id string) (string, error) {
	return sc.Ask(ctx, plan.Question{ID: id, Prompt: id})
}
