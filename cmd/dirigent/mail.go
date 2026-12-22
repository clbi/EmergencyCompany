package main

// The company's own mail (ADR 0032): the choice in the plan, the mail server
// and the webmail on the router, and the settings on the Email page.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/conductor/phoneprofile"
	"github.com/clbi/emergencycompany/internal/oidcclient"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/mail"
)

const (
	qMail   = "mail.choice"
	mailYes = "Yes"
	// mailAdminPort is the mail service's API for the conductor.
	mailAdminPort = "7444"
	// mailRelayFile is the other mail server that the mail is sent through, if any.
	mailRelayFile = "mailrelay.json"
	// mailRelaySecret is its password among the conductor's secrets.
	mailRelaySecret = "mail.relay.password"
	// mailSenderSecret is the password for the account the conductor sends from.
	mailSenderSecret = "mail.sender"
)

// mailRelay is another mail server that all mail to others is sent through,
// for an internet connection where port 25 is blocked.
type mailRelay struct {
	mail.Relay
	// SPFInclude is the domain the provider wants in the SPF record.
	SPFInclude string `json:"spfInclude,omitempty"`
}

func (r mailRelay) validate() error {
	if r.Host == "" || strings.ContainsAny(r.Host, " /:@'\"\r\n") {
		return errors.New("enter the relay's name, for example smtp.example.com")
	}
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("enter the relay's port, usually 587 or 465")
	}
	if r.SPFInclude != "" && validDomain(strings.ReplaceAll(r.SPFInclude, "_", "")) != nil {
		return errors.New("enter only the domain for SPF, for example spf.example.com")
	}
	return nil
}

// mailRelay is the saved relay, or nil when the mail is sent directly.
func (env *Env) mailRelay() (*mailRelay, error) {
	b, err := os.ReadFile(filepath.Join(env.StateDir, mailRelayFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r mailRelay
	return &r, json.Unmarshal(b, &r)
}

// setMailRelay saves the relay; nil sends the mail directly. Without a new
// password the old one is kept, but only for the same account on the same server.
func (env *Env) setMailRelay(r *mailRelay, password string) error {
	path := filepath.Join(env.StateDir, mailRelayFile)
	if r == nil {
		if _, err := env.Secrets.set(mailRelaySecret, ""); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := r.validate(); err != nil {
		return err
	}
	old, err := env.mailRelay()
	if err != nil {
		return err
	}
	switch {
	case r.Username == "":
		password = ""
	case password == "" && old != nil && old.Host == r.Host && old.Username == r.Username:
		password = env.Secrets.value(mailRelaySecret)
	}
	if r.Username != "" && password == "" {
		return errors.New("enter the password for the relay")
	}
	if _, err := env.Secrets.set(mailRelaySecret, password); err != nil {
		return err
	}
	return writeJSONFile(path, r)
}

// mailOn says whether the company has chosen its own mail server.
func (env *Env) mailOn() bool {
	a := env.answers()
	return a[qMail] == mailYes && a["m365.choice"] != m365tenant.Yes
}

func mailSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "mailchoice", Title: "Email: choice", DependsOn: []string{"m365val"}, Run: env.mailChoice},
		{ID: "mail", Title: "Email server and webmail", DependsOn: []string{"mailchoice", "idp"}, Run: env.mailStep},
	}
}

// mailChoice asks whether the company should have its own mail server.
func (env *Env) mailChoice(ctx context.Context, sc *plan.StepContext) error {
	m365, err := m365tenant.Enabled(ctx, sc)
	if err != nil {
		return err
	}
	if m365 {
		sc.Progress(1, "The email is in Microsoft 365.")
		return nil
	}
	v, err := sc.Ask(ctx, plan.Question{
		ID:     qMail,
		Prompt: "Should the company have its own email server?",
		Help: "Everyone in the directory gets a mailbox and a webmail, and it is ready to use when the plan is done. Email to and from others also needs " +
			"a few DNS records at the domain's DNS provider; the Email page shows exactly which. Choose No if the company's email is somewhere else and still works.",
		Choices: []string{"No", mailYes},
	})
	if err != nil {
		return err
	}
	if v == mailYes {
		sc.Progress(1, "The email server is installed when the sign-in service is running.")
	} else {
		sc.Progress(1, "The company has no email server of its own here.")
	}
	return nil
}

// mailKey is the key that signs outgoing mail, in PEM format. The public part
// is in the DNS, so it must stay the same.
func (env *Env) mailKey() (string, error) {
	return env.Secrets.get("mail.dkim", func() (string, error) {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return "", err
		}
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return "", err
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})), nil
	})
}

// mailRecords are the DNS records for the mail. address is the company's
// public IPv4 address, or empty.
func (env *Env) mailRecords(domain, address string) ([]mail.Record, error) {
	key, err := env.mailKey()
	if err != nil {
		return nil, err
	}
	relay, err := env.mailRelay()
	if err != nil {
		return nil, err
	}
	c := mail.RecordConfig{Domain: domain, Host: string(conductor.SvcMail) + "." + domain, PublicAddress: address, DKIMKey: key}
	if relay != nil {
		c.Relay, c.SPFInclude = true, relay.SPFInclude
	}
	return mail.Records(c)
}

// mailZone are the same records in the company's own DNS, apart from the
// server's address, which is the one inside the network.
func (env *Env) mailZone(domain string) ([]dns.Record, error) {
	if !env.mailOn() {
		return nil, nil
	}
	recs, err := env.mailRecords(domain, "")
	if err != nil {
		return nil, err
	}
	var out []dns.Record
	for _, r := range recs {
		if r.Type != "A" {
			out = append(out, dns.Record{Name: r.Name + ".", Type: r.Type, Value: r.ZoneValue()})
		}
	}
	return out, nil
}

// mailPortsOut are the ports the mail server needs on the internet: other mail
// servers, their security policies (MTA-STS) and the relay.
func (env *Env) mailPortsOut() []firewall.Port {
	out := []firewall.Port{{Proto: "tcp", Port: 25}, {Proto: "tcp", Port: 443}}
	if r, err := env.mailRelay(); err == nil && r != nil && r.Port != 25 && r.Port != 443 {
		out = append(out, firewall.Port{Proto: "tcp", Port: uint16(r.Port)}) // validated when it is saved
	}
	return out
}

// mailWorkloads are the workloads, in the order they start.
var mailWorkloads = []string{mail.ServerWorkload, mail.RoundcubeWorkload, mail.WebWorkload}

func (env *Env) mailStep(ctx context.Context, sc *plan.StepContext) error {
	m365, err := m365tenant.Enabled(ctx, sc)
	if err != nil {
		return err
	}
	on := false
	if !m365 {
		v, err := conductor.Answer(ctx, sc, qMail)
		if err != nil {
			return err
		}
		on = v == mailYes
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	if !on {
		return env.removeMail(ctx, sc, s)
	}

	// Usually the sign-in service's step has made the accounts already; an
	// environment from before the mail server gets them here.
	newClient := env.Secrets.value("oidc.mail") == ""
	dirPassword, err := env.ldapAccount("mail")
	if err != nil {
		return err
	}
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	if newClient {
		at, err := env.siteOn(ctx, s, env.placementOf(ctx, s.RouterHost)["idp"])
		if err != nil {
			return err
		}
		if err := env.deployIDP(ctx, sc, at); err != nil {
			return err
		}
	}
	sc.Progress(0.1, "letting the mail server out through the firewall and adding its DNS records")
	if err := env.deployFirewall(ctx, sc, s); err != nil {
		return err
	}
	if err := env.dns(ctx, sc); err != nil {
		return err
	}
	if err := env.deployMail(ctx, sc, s, dirPassword); err != nil {
		return err
	}
	if env.Mail != nil {
		env.Mail.refresh()
	}
	sc.Progress(1, fmt.Sprintf("the email server and the webmail at https://%s are running. Everyone in the directory has a mailbox. Add the DNS records on the Email page so that email to and from others works.", s.Name(conductor.SvcMail)))
	return nil
}

func (env *Env) deployMail(ctx context.Context, sc *plan.StepContext, s *conductor.Site, dirPassword string) error {
	base := ldap.BaseDN(s.Domain)
	host, ip := s.Name(conductor.SvcMail), s.Svc(conductor.SvcMail)
	set := mail.Settings{Company: s.Company, Domain: s.Domain, Host: host, Address: ip, DirectoryPassword: dirPassword,
		Directory:      mail.Directory{URL: "ldaps://" + net.JoinHostPort(s.Addr.Router.String(), "636"), BaseDN: base, BindDN: ldap.ServiceDN(base, "mail")},
		DirectoryCAPEM: env.hostsCAPEM(), RelayPassword: env.Secrets.value(mailRelaySecret),
		ServerImage: env.Images["stalwart"], WebmailImage: env.Images["roundcube"]}
	var err error
	if set.AdminPassword, err = env.Secrets.get("mail.admin", conductor.RandomSecret); err != nil {
		return err
	}
	if set.DKIMKey, err = env.mailKey(); err != nil {
		return err
	}
	if set.WebmailKey, err = env.Secrets.get("mail.webmail", func() (string, error) { return rand.Text()[:24], nil }); err != nil {
		return err
	}
	if set.CertPEM, set.KeyPEM, err = env.companyCert(ctx, s, "mail", host, ip); err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	set.CAPEM = string(caPEM)
	ws, err := mail.Workloads(set)
	if err != nil {
		return err
	}
	for i, w := range ws {
		sc.Progress(0.3+0.2*float64(i), "starting "+w.Name+" (images are downloaded the first time, this can take a few minutes)")
		if err := env.deployOnly(ctx, sc, s, w); err != nil {
			return err
		}
	}

	sec, err := env.clientSecret("mail")
	if err != nil {
		return err
	}
	cfg := mail.Config{Domain: s.Domain, Host: host, Directory: set.Directory,
		Server: "http://ec-" + mail.ServerWorkload + ":8080", Webmail: "http://ec-" + mail.RoundcubeWorkload,
		OIDC: &oidcclient.Config{Issuer: s.Issuer(), ClientID: "mail", ClientSecret: sec,
			RedirectURL: "https://" + host + "/oidc/callback", Scopes: []string{"profile"}}}
	relay, err := env.mailRelay()
	if err != nil {
		return err
	}
	if relay != nil {
		cfg.Relay = &relay.Relay
	}
	sc.Progress(0.7, "starting the webmail on https://"+host)
	port := func(h, c int) agentapi.Port { return agentapi.Port{HostIP: ip, Host: h, Container: c} }
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcMail, What: "the mail server", CA: conductor.CompanyCA, CertName: "mail", Health: "/healthz", HealthWait: 5 * time.Minute,
		Workload: agentapi.Workload{Name: mail.WebWorkload, Service: "mail", Network: mail.Network, Hosts: s.Hosts(conductor.SvcID),
			Ports: []agentapi.Port{port(443, 8443), port(7444, 7444)},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg), "admin-ca.crt": env.hostsCAPEM(), "admin.password": set.AdminPassword}},
	}); err != nil {
		return err
	}
	// The conductor's own mail is sent from an account in the new server.
	var acc mail.Account
	if err := env.adminCall(ctx, http.MethodPost, mailAdmin, "/v1/sender", nil, &acc); err != nil {
		return err
	}
	_, err = env.Secrets.set(mailSenderSecret, acc.Password)
	return err
}

// removeMail takes the mail server away when the answer has changed. The
// mailboxes stay on the host.
func (env *Env) removeMail(ctx context.Context, sc *plan.StepContext, s *conductor.Site) error {
	list, err := s.Client.List(ctx)
	if err != nil {
		return err
	}
	removed := false
	for _, n := range slices.Backward(mailWorkloads) {
		if hasWorkload(list, n) {
			sc.Progress(0.3, "stopping "+n)
			if err := s.Client.Remove(ctx, n); err != nil {
				return err
			}
			removed = true
		}
	}
	if removed {
		if err := env.deployFirewall(ctx, sc, s); err != nil {
			return err
		}
		if err := env.dns(ctx, sc); err != nil {
			return err
		}
	}
	sc.Progress(1, "The company has no email server of its own here.")
	return nil
}

// publicIPv4 is the company's public address, or empty if it is not known.
// lookup answers questions to the public DNS.
func (env *Env) publicIPv4(ctx context.Context, lookup func(ctx context.Context, name, typ string) ([]string, error)) string {
	host := env.publicAddress(ctx)
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Is4() && publicAddr(a) {
			return host
		}
		return ""
	}
	if host == "" {
		return ""
	}
	found, err := lookup(ctx, host, "A")
	if err != nil || len(found) != 1 {
		return ""
	}
	if a, err := netip.ParseAddr(found[0]); err != nil || !publicAddr(a) {
		return ""
	}
	return found[0]
}

// LocalMail is the company's own mail server for the phone profiles' mail, or
// nil when there is none.
func (d capabilityDeps) LocalMail() (*phoneprofile.LocalMail, error) {
	env := d.env
	pw := env.Secrets.value(mailSenderSecret)
	if !env.mailOn() || !env.stepDone("mail") || pw == "" {
		return nil, nil
	}
	a := env.answers()
	domain := strings.ToLower(strings.TrimSpace(a[conductor.QDomain]))
	ap, err := conductor.PlanAddresses(a[conductor.QSubnet])
	if err != nil {
		return nil, err
	}
	_, pool, err := env.companyCA()
	if err != nil {
		return nil, err
	}
	from := "noreply@" + domain
	return &phoneprofile.LocalMail{
		Settings: phoneprofile.MailSettings{Host: string(conductor.SvcMail) + "." + domain, Port: 465, Username: from, From: from},
		Password: pw, Address: ap.Services[conductor.SvcMail].String(), TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}, nil
}
