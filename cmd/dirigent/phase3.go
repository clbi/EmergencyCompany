package main

// Phase 3: the company's PKI, identity service, vault, Wi-Fi (RADIUS), VPN and chat.
// All web services get their own address in the LAN (see conductor.AddressPlan.Services) so
// they can answer on port 443 with their own name.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/apps/mattermost"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/cccp"
	"github.com/clbi/emergencycompany/internal/dirclient"
	"github.com/clbi/emergencycompany/internal/guiauth"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	pkisvc "github.com/clbi/emergencycompany/internal/services/pki"
	"github.com/clbi/emergencycompany/internal/services/radius"
	socdsvc "github.com/clbi/emergencycompany/internal/services/socd"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/vpn"
)

const (
	// vpnPort is WireGuard's port, the only one open from the internet.
	vpnPort = 51820
	// vpnComputersPort is the VPN service's API where client management adds the
	// company's computers (ADR 0018).
	vpnComputersPort = "7444"
	// companyCAFile is the company's CA certificate in the conductor's state.
	companyCAFile = "foretags-ca.crt"
)

func phase3Steps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "pki", Title: "Company certificates (PKI)", DependsOn: []string{"dns"}, Run: env.pkiStep},
		{ID: "idp", Title: "Sign-in service with passkeys", DependsOn: []string{"pki", "ldap"}, Reads: []string{"signIn"}, Run: env.idpStep},
		{ID: "valv", Title: "Secrets vault", DependsOn: []string{"idp"}, Run: env.vaultStep},
		{ID: "radius", Title: "Wi-Fi sign-in (RADIUS)", DependsOn: []string{"valv"}, Run: env.radiusStep},
		{ID: "vpn", Title: "VPN (WireGuard)", DependsOn: []string{"idp"}, Run: env.vpnStep},
		{ID: "chatt", Title: "Chat (Mattermost)", DependsOn: []string{"valv"}, Run: env.chatStep},
		{ID: "socd", Title: "Logging and alerts (socd)", DependsOn: []string{"valv"}, Run: env.socdStep},
		{ID: "cccp", Title: "Compliance and vulnerabilities (CCCP)", DependsOn: []string{"valv"}, Run: env.cccpCap().Step},
		{ID: "git", Title: "Git server for the environment repo (Forgejo)", DependsOn: []string{"valv"}, Run: env.gitStep},
		{ID: "intranet", Title: "Intranet with contact list", DependsOn: []string{"idp", "chatt", "vpn", "filserver", "m365val", "mailchoice"}, Run: env.intranetStep},
		{ID: "fas3klar", Title: "Sign-in and services are ready", DependsOn: []string{"klart", "radius", "vpn", "chatt", "socd", "cccp"}, Run: env.phase3Summary},
	}
}

// companyCA is the company's CA, which the PKI step has fetched.
func (env *Env) companyCA() ([]byte, *x509.CertPool, error) {
	b, err := os.ReadFile(filepath.Join(env.StateDir, companyCAFile))
	if err != nil {
		return nil, nil, fmt.Errorf("the company CA is missing, run the PKI step: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, nil, errors.New("the company CA file is damaged")
	}
	return b, pool, nil
}

// companyClient is an HTTP client with the conductor's client certificate that
// trusts the company's CA and reaches the services on their addresses.
func (env *Env) companyClient(s *conductor.Site) (*http.Client, error) {
	_, pool, err := env.companyCA()
	if err != nil {
		return nil, err
	}
	tc := env.Hosts.ClientTLS().Clone()
	tc.RootCAs = pool
	tc.MinVersion = tls.VersionTLS12
	hosts := s.Hosts(conductor.ServiceNames...)
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, p, err := net.SplitHostPort(addr); err == nil && hosts[h] != "" {
				addr = net.JoinHostPort(hosts[h], p)
			}
			return d.DialContext(ctx, network, addr)
		}}}, nil
}

// companyCert gives a certificate from the company's PKI, saved among the
// secrets. The names are DNS names and addresses.
func (env *Env) companyCert(ctx context.Context, s *conductor.Site, name string, names ...string) (string, string, error) {
	return env.signCompany(ctx, s, name, "", names...)
}

// companyClientCert gives a client certificate from the company's PKI with cn
// as name, saved among the secrets.
func (env *Env) companyClientCert(ctx context.Context, s *conductor.Site, name, cn string) (string, string, error) {
	return env.signCompany(ctx, s, name, cn)
}

func (env *Env) signCompany(ctx context.Context, s *conductor.Site, name, clientName string, names ...string) (string, string, error) {
	if c, k := env.Secrets.value(name+".crt"), env.Secrets.value(name+".key"); c != "" && k != "" && !lacksAddress(c, names) {
		return c, k, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.CertificateRequest{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", "", err
	}
	body, _ := json.Marshal(pkisvc.SignRequest{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), ValidityDays: 365,
		Client: clientName != "", ClientName: clientName})
	hc, err := env.companyClient(s)
	if err != nil {
		return "", "", err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+s.Name(conductor.SvcPKI)+"/v1/sign", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("the PKI is not responding: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", "", fmt.Errorf("the PKI issued no certificate for %s: %s %s", name, resp.Status, strings.TrimSpace(string(b)))
	}
	var sr pkisvc.SignResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return "", "", err
	}
	k, err := pki.EncodeKey(key)
	if err != nil {
		return "", "", err
	}
	// The chain with the CA, so clients that only have the root certificate manage.
	return env.storePair(name, sr.Certificate+sr.CA, string(k))
}

func (env *Env) pkiStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcPKI)
	cfg := pkisvc.Config{Name: s.Company + " CA", Domain: s.Domain, Networks: []string{s.Addr.Subnet.String()},
		BaseURL: "https://" + s.Name(conductor.SvcPKI), Listen: net.JoinHostPort(ip, "443"), ServerNames: []string{s.Name(conductor.SvcPKI), ip}}
	sc.Progress(0.2, "starting the company certificate authority on "+s.Name(conductor.SvcPKI))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "pki", Service: "pki", HostNetwork: true, Data: true, Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443)},
		Files: map[string]string{"config.json": conductor.MustJSON(cfg), "admin-ca.crt": string(pki.EncodeCert(env.Hosts.CA().Cert))},
	}); err != nil {
		return err
	}
	// The CA is created by the service itself. The conductor fetches it right
	// after the start over its own network and checks that it belongs with the
	// server's certificate and the company's domain.
	sc.Progress(0.6, "getting the company CA certificate")
	var caPEM []byte
	err = waitFor(ctx, time.Minute, func() error {
		var peer []*x509.Certificate
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // trust on first contact, checked below
			VerifyConnection:   func(cs tls.ConnectionState) error { peer = cs.PeerCertificates; return nil },
		}}}
		resp, err := hc.Get("https://" + net.JoinHostPort(ip, "443") + "/ca.crt")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("ca.crt: %s", resp.Status)
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return errors.New("ca.crt is not PEM")
		}
		ca, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		if !ca.IsCA || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != s.Domain {
			return fmt.Errorf("the CA is not constrained to %s", s.Domain)
		}
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		if len(peer) == 0 {
			return errors.New("no server certificate")
		}
		if _, err := peer[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: s.Name(conductor.SvcPKI)}); err != nil {
			return fmt.Errorf("the server certificate is not issued by the CA: %w", err)
		}
		caPEM = b
		return nil
	})
	if err != nil {
		return fmt.Errorf("the PKI is not responding: %w", err)
	}
	if err := os.WriteFile(filepath.Join(env.StateDir, companyCAFile), caPEM, 0o644); err != nil {
		return err
	}
	if _, err := trustSystemCA(ctx, caPEM); err != nil {
		sc.Log.Warn("the conductor's machine could not trust the company CA", "error", err)
	}
	sc.Progress(1, fmt.Sprintf("the company CA is ready. The computers must trust it: https://%s/ca.crt (also in the conductor at /foretags-ca.crt)", s.Name(conductor.SvcPKI)))
	return nil
}

// clientSecret gives the client secret for an app in the identity service.
func (env *Env) clientSecret(app string) (string, error) {
	return env.Secrets.get("oidc."+app, conductor.RandomSecret)
}

func (env *Env) idpStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	return env.deployIDP(ctx, sc, s)
}

// deployIDP starts the sign-in service on the site's host with the apps that
// sign in through it.
func (env *Env) deployIDP(ctx context.Context, sc *plan.StepContext, s *conductor.Site) error {
	// Service account in the directory for lookups when someone signs in with a passkey.
	pw, err := env.ldapAccount("idp")
	if err != nil {
		return err
	}
	// The intranet and the mail server read the directory with accounts of
	// their own. They are added here too, so that the directory is only
	// restarted once.
	for _, name := range []string{"intranet", "mail"} {
		if _, err := env.ldapAccount(name); err != nil {
			return err
		}
	}
	sc.Progress(0.1, "adding the services' accounts to the directory")
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	if err := env.ensureAdminGroup(ctx); err != nil {
		return err
	}

	cfg := idp.Config{
		Issuer: s.Issuer(), Listen: net.JoinHostPort(s.Svc(conductor.SvcID), "443"), Company: s.Company, MailDomain: s.Domain,
		LDAP: "ldaps://" + net.JoinHostPort(s.Addr.Router.String(), "636"), BaseDN: ldap.BaseDN(s.Domain),
		LDAPBindDN: ldap.ServiceDN(ldap.BaseDN(s.Domain), "idp"), LDAPBindPassword: pw,
		// Microsoft 365 is always included; it is only used once the domain is
		// federated to the identity service (the step m365passkey, ADR 0011).
		SAML: []idp.SAMLServiceProvider{idp.EntraServiceProvider(s.Domain)},
	}
	var dirigentRedirects []string
	for _, u := range env.GUIURLs() {
		dirigentRedirects = append(dirigentRedirects, u+"/oidc/callback")
	}
	apps := []struct {
		id, name  string
		redirects []string
		gitlab    bool
		groups    []string
	}{
		{"dirigent", "the conductor", dirigentRedirects, false, []string{conductor.AdminGroup}},
		{"valv", "the vault", []string{"https://" + s.Name(conductor.SvcVault) + "/oidc/callback"}, false, nil},
		{"vpn", "VPN", []string{"https://" + s.Name(conductor.SvcVPN) + "/oidc/callback"}, false, nil},
		{"mattermost", "the chat", []string{mattermost.RedirectURI("https://" + s.Name(conductor.SvcChat))}, true, nil},
		{"cccp", "CCCP (compliance and vulnerabilities)", []string{cccp.Redirect(s)}, false, []string{conductor.AdminGroup}},
		{"socd", "socd (logs and alerts)", []string{"https://" + s.Name(conductor.SvcSOC) + socdsvc.CallbackPath}, false, []string{conductor.AdminGroup}},
		{"git", "the git server (environment repo)", []string{gitRedirect(s)}, false, nil},
		{"intranet", "the intranet", []string{"https://" + s.Name(conductor.SvcIntranet) + "/oidc/callback"}, false, nil},
		{"mail", "the webmail", []string{"https://" + s.Name(conductor.SvcMail) + "/oidc/callback"}, false, nil},
	}
	for _, a := range apps {
		if len(a.redirects) == 0 {
			continue
		}
		sec, err := env.clientSecret(a.id)
		if err != nil {
			return err
		}
		cfg.Clients = append(cfg.Clients, idp.Client{ID: a.id, Name: a.name, SecretSHA256: idp.HashSecret(sec),
			RedirectURIs: a.redirects, GitLab: a.gitlab, Groups: a.groups})
	}
	own, err := env.appClients(ctx, s.Domain)
	if err != nil {
		return err
	}
	cfg.Clients = append(cfg.Clients, own...)
	sc.Progress(0.4, "starting the sign-in service on "+s.Issuer())
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcID, What: "the sign-in service", CA: conductor.HostsCA, Health: "/.well-known/openid-configuration",
		Workload: agentapi.Workload{
			Name: "idp", Service: "idp", HostNetwork: true, Data: true, Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443)},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg)},
		},
	}); err != nil {
		return err
	}
	// The conductor itself now also signs in via the identity service.
	caPEM, _, _ := env.companyCA()
	if len(dirigentRedirects) > 0 {
		sec, _ := env.clientSecret("dirigent")
		if err := guiauth.SaveOIDC(env.StateDir, guiauth.OIDCSettings{
			Config:     oidcclient.Config{Issuer: s.Issuer(), ClientID: "dirigent", ClientSecret: sec, RedirectURL: dirigentRedirects[0], Scopes: []string{"profile", "groups"}},
			AdminGroup: conductor.AdminGroup, CAPEM: string(caPEM), Hosts: s.Hosts(conductor.SvcID),
		}); err != nil {
			return err
		}
	}
	sc.Progress(1, fmt.Sprintf("the sign-in service is running on %s. Add yourself to the group %s under Users to be able to sign in to the conductor with your account and your passkey.", s.Issuer(), conductor.AdminGroup))
	return nil
}

// ensureAdminGroup creates the group that may use the conductor.
func (env *Env) ensureAdminGroup(ctx context.Context) error {
	u := env.Directory.adminURL()
	if u == "" {
		return errors.New("the directory is not installed")
	}
	c := dirclient.New(u, env.Hosts.ClientTLS())
	gs, err := c.Groups(ctx)
	if err != nil {
		return err
	}
	for _, g := range gs {
		if g.CN == conductor.AdminGroup {
			return nil
		}
	}
	_, err = c.PutGroup(ctx, ldap.Group{CN: conductor.AdminGroup, Description: "May use the conductor", Members: []string{}})
	return err
}

// vaultPut saves e in the vault.
func (env *Env) vaultPut(ctx context.Context, s *conductor.Site, path string, e vault.Entry) error {
	b, _ := json.Marshal(e)
	return env.vaultCall(ctx, s, http.MethodPut, path, b, http.StatusOK)
}

// formerlyShared are entries that older versions shared with all staff under
// delat/. Only the administrators may see them, so the vault step removes the
// shared copies; the values are among the services' passwords under tjanster/.
var formerlyShared = []string{"socd", "backup", "git", "cccp"}

// vaultDelete removes an entry from the vault, if it exists.
func (env *Env) vaultDelete(ctx context.Context, s *conductor.Site, path string) error {
	return env.vaultCall(ctx, s, http.MethodDelete, path, nil, http.StatusNoContent, http.StatusNotFound)
}

// vaultCall calls the vault's API with the conductor's client certificate.
func (env *Env) vaultCall(ctx context.Context, s *conductor.Site, method, path string, body []byte, want ...int) error {
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+s.Name(conductor.SvcVault)+"/v1/secrets/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if !slices.Contains(want, resp.StatusCode) {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("the vault: %s %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (env *Env) vaultStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	vkey, err := env.Secrets.get("valv.nyckel", func() (string, error) { return vault.NewKey(), nil })
	if err != nil {
		return err
	}
	sec, err := env.clientSecret("valv")
	if err != nil {
		return err
	}
	cn := env.Hosts.ClientTLS().Certificates[0].Leaf
	cfg := vault.Config{
		Listen: net.JoinHostPort(s.Svc(conductor.SvcVault), "443"),
		Access: []vault.Access{{CN: clientCN(cn), Prefixes: []string{""}, Write: true}},
		OIDC: &oidcclient.Config{Issuer: s.Issuer(), ClientID: "valv", ClientSecret: sec,
			RedirectURL: "https://" + s.Name(conductor.SvcVault) + "/oidc/callback", Scopes: []string{"profile", "groups"}},
		// The administrators need the services' passwords (the Windows local
		// administrator, the Samba AD Administrator) and see them on the page.
		AdminGroups: []string{conductor.AdminGroup},
	}
	sc.Progress(0.3, "starting the vault on https://"+s.Name(conductor.SvcVault))
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcVault, What: "the vault", CA: conductor.CompanyCA,
		Workload: agentapi.Workload{
			Name: "valv", Service: "vault", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcID),
			Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443)},
			Files:   map[string]string{"config.json": conductor.MustJSON(cfg), "vault.key": vkey, "admin-ca.crt": env.hostsCAPEM()},
		},
	}); err != nil {
		return err
	}
	// The plan's own secrets are put in the vault, except the vault's key and
	// private keys.
	sc.Progress(0.7, "putting the plan's secrets in the vault")
	if err := waitFor(ctx, time.Minute, func() error {
		return env.vaultPut(ctx, s, "tjanster/dirigent/kontroll", vault.Entry{Value: "ok"})
	}); err != nil {
		return withLog(ctx, s.Client, "valv", fmt.Errorf("the vault is not responding: %w", err))
	}
	for _, n := range env.Secrets.names() {
		if n == "valv.nyckel" || strings.HasSuffix(n, ".key") || strings.HasSuffix(n, ".crt") || strings.HasSuffix(n, ".hash") {
			continue
		}
		if err := env.vaultPut(ctx, s, "tjanster/"+strings.ReplaceAll(n, ".", "/"), vault.Entry{Value: env.Secrets.value(n), Note: "created by the conductor"}); err != nil {
			return err
		}
	}
	for _, n := range formerlyShared {
		if err := env.vaultDelete(ctx, s, "delat/"+n); err != nil {
			return err
		}
	}
	sc.Progress(1, fmt.Sprintf("the vault is running. Staff share passwords at https://%s and sign in with their account.", s.Name(conductor.SvcVault)))
	return nil
}

func clientCN(c *x509.Certificate) string {
	if c == nil {
		return "dirigent"
	}
	return c.Subject.CommonName
}

func (env *Env) radiusStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	sec, err := env.Secrets.get("radius.accesspunkter", conductor.RandomSecret)
	if err != nil {
		return err
	}
	r := s.Addr.Router.String()
	cfg := radius.Config{
		Listen: net.JoinHostPort(r, "1812"),
		LDAP:   "ldaps://" + net.JoinHostPort(r, "636"), BaseDN: ldap.BaseDN(s.Domain),
		Clients: []radius.Client{{Name: "accesspunkter", Address: s.Addr.Subnet.String(), Secret: sec}},
	}
	sc.Progress(0.3, "starting RADIUS on "+r)
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcRadius, What: "Wi-Fi sign-in", CA: conductor.HostsCA,
		Workload: agentapi.Workload{
			Name: "radius", Service: "radius", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: agentapi.UDP(1812)},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg)},
		},
	}); err != nil {
		return err
	}
	if err := env.vaultPut(ctx, s, "delat/wifi-radius", vault.Entry{Title: "RADIUS for the Wi-Fi access points", Value: sec,
		Username: r + ":1812", Note: "Set the access points to WPA2/WPA3-Enterprise with this server and secret.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Wi-Fi sign-in is running. Set the access points to WPA2/WPA3-Enterprise with RADIUS server %s port 1812; the secret is in the vault under \"RADIUS for the Wi-Fi access points\". Users choose EAP-TTLS with PAP, the server name %s and the company CA.", r, s.Name(conductor.SvcRadius)))
	return nil
}

// tunnelNet is the VPN's network, which must not collide with the LAN. It
// holds just over a thousand computers and devices.
func tunnelNet(lan netip.Prefix) string {
	for _, c := range []string{"10.99.0.1/22", "10.98.0.1/22", "172.31.252.1/22"} {
		p := netip.MustParsePrefix(c)
		if !p.Overlaps(lan) {
			return c
		}
	}
	return "192.168.252.1/22"
}

// wanAddress is the host's address on the WAN card, as a suggestion for the VPN's address.
func wanAddress(s *conductor.Site) string {
	for _, i := range s.Info.Interfaces {
		if i.Name == s.WAN {
			for _, a := range i.Addresses {
				if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
					return p.Addr().String()
				}
			}
		}
	}
	return ""
}

func (env *Env) vpnStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	endpoint, err := sc.Ask(ctx, plan.Question{
		ID:      "vpn.address",
		Prompt:  "Which address reaches the VPN from the internet?",
		Help:    fmt.Sprintf("The company's public IP address or a name that points to it. The firewall lets UDP %d through to the router.", vpnPort),
		Default: wanAddress(s),
		Validate: func(v string) error {
			v = strings.TrimSpace(v)
			if v == "" || strings.ContainsAny(v, " /") {
				return errors.New("enter an address or a name, for example 203.0.113.7 or vpn.example.com")
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	endpoint = strings.TrimSpace(endpoint)
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		endpoint = net.JoinHostPort(endpoint, fmt.Sprint(vpnPort))
	}
	sec, err := env.clientSecret("vpn")
	if err != nil {
		return err
	}
	cfg := vpn.Config{Interface: "wg0", ListenPort: vpnPort, Address: tunnelNet(s.Addr.Subnet), Endpoint: endpoint,
		DNS: []string{s.Addr.Router.String()}, Routes: []string{s.Addr.Subnet.String()}, Web: net.JoinHostPort(s.Svc(conductor.SvcVPN), "443"),
		Computers: net.JoinHostPort(s.Svc(conductor.SvcVPN), vpnComputersPort),
		OIDC: &oidcclient.Config{Issuer: s.Issuer(), ClientID: "vpn", ClientSecret: sec,
			RedirectURL: "https://" + s.Name(conductor.SvcVPN) + "/oidc/callback", Scopes: []string{"profile", "groups"}}}
	sc.Progress(0.3, "starting the VPN, the clients connect to "+endpoint)
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcVPN, What: "the VPN", CA: conductor.CompanyCA,
		Workload: agentapi.Workload{
			Name: "vpn", Service: "vpn", HostNetwork: true, Data: true, Capabilities: []string{"NET_ADMIN"},
			Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.UDP(vpnPort), agentapi.TCP(443, 7444))},
			Devices: []string{"/dev/net/tun"}, Hosts: s.Hosts(conductor.SvcID),
			Files: map[string]string{"config.json": conductor.MustJSON(cfg), "admin-ca.crt": env.hostsCAPEM()},
		},
	}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("the VPN is running. The company's computers get a tunnel of their own that is always up outside the office; "+
		"users add phones and their own devices at https://%s and scan the QR code in the WireGuard app.", s.Name(conductor.SvcVPN)))
	return nil
}

func (env *Env) chatStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	sec, err := env.clientSecret("mattermost")
	if err != nil {
		return err
	}
	dbpw, err := env.Secrets.get("mattermost.databas", conductor.RandomSecret)
	if err != nil {
		return err
	}
	crt, key, err := env.companyCert(ctx, s, "chatt", s.Name(conductor.SvcChat), s.Svc(conductor.SvcChat))
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ws, err := mattermost.Workloads(mattermost.Settings{SiteURL: "https://" + s.Name(conductor.SvcChat), BindIP: s.Svc(conductor.SvcChat),
		Issuer: s.Issuer(), ClientID: "mattermost", ClientSecret: sec, DBPassword: dbpw,
		CAPEM: string(caPEM), CertPEM: crt, KeyPEM: key, Image: env.Images["mattermost"], DBImage: env.Images["postgres"]})
	if err != nil {
		return err
	}
	for i, w := range ws {
		w.Hosts = s.Hosts(conductor.SvcID)
		sc.Progress(0.2+0.3*float64(i), "starting "+w.Name+" (images are downloaded the first time, this can take a few minutes)")
		if err := env.deployOnly(ctx, sc, s, w); err != nil {
			return err
		}
	}
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	sc.Progress(0.8, "waiting for the chat to start")
	if err := waitFor(ctx, 5*time.Minute, func() error {
		resp, err := hc.Get("https://" + s.Name(conductor.SvcChat) + "/api/v4/system/ping")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("the chat is not responding: %w", err)
	}
	sc.Progress(1, fmt.Sprintf("the chat is running at https://%s. Whoever signs in first becomes its administrator.", s.Name(conductor.SvcChat)))
	return nil
}

func (env *Env) phase3Summary(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Done. Sign-in: %s. Chat: https://%s. Vault: https://%s. VPN: https://%s. Wi-Fi: RADIUS %s:1812. Logs and alerts: https://%s. Compliance and vulnerabilities (CCCP): https://%s. The computers must trust the company CA: https://%s/ca.crt.",
		s.Issuer(), s.Name(conductor.SvcChat), s.Name(conductor.SvcVault), s.Name(conductor.SvcVPN), s.Addr.Router, s.Name(conductor.SvcSOC), s.Name(conductor.SvcCCCP), s.Name(conductor.SvcPKI)))
	return nil
}
