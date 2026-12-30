// Package m365tenant is the conductor's Microsoft 365 capability (ADR 0008).
//
// Microsoft 365 as an option. The technician gets the tenant and the licences;
// the conductor signs in with a device code, creates its own app registration
// and then manages the domain, users and Teams via Microsoft Graph. See ADR 0008.
package m365tenant

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

const (
	AppName = "EmergencyCompany dirigent"
	// SecretName is the app's client secret among the conductor's secrets.
	SecretName = "m365.klienthemlighet"
	// passwordPrefix is followed by the username: the initial password in M365.
	passwordPrefix = "m365.startlosenord."
	Yes            = "Yes"
	NoLicense      = "No licence"
	// The answers to the question m365.passkey.
	PasskeyYes = "Yes, with a passkey via the company sign-in"
	PasskeyNo  = "No, with their own passwords in Microsoft 365"
	// DNSLater is the answer to m365.dnsposter when the records are not added yet.
	DNSLater = "I will do it later"
	// NotInDirectory is a user who has been removed from the directory but not
	// yet blocked in the tenant.
	NotInDirectory = "not in the directory"
)

// State is what the conductor knows about the tenant. It is saved in
// m365.json and shown on the GUI's M365 page.
type State struct {
	Enabled       bool             `json:"enabled"`
	Tenant        string           `json:"tenant,omitempty"`
	TenantID      string           `json:"tenantId,omitempty"`
	ClientID      string           `json:"clientId,omitempty"`
	AdminID       string           `json:"adminId,omitempty"`
	AdminUPN      string           `json:"adminUpn,omitempty"`
	Company       string           `json:"company,omitempty"`
	Domain        string           `json:"domain,omitempty"`
	Verified      bool             `json:"verified"`
	VerifyRecord  *m365.DNSRecord  `json:"verifyRecord,omitempty"`
	Records       []m365.DNSRecord `json:"records,omitempty"`
	SKU           string           `json:"sku,omitempty"`
	SKUName       string           `json:"skuName,omitempty"`
	UsageLocation string           `json:"usageLocation,omitempty"`
	// Passkey is the technician's choice that the users sign in to M365 with
	// their passkey via the identity service. Federated is true when the domain
	// is federated at Microsoft.
	Passkey     bool              `json:"passkey"`
	Federated   bool              `json:"federated"`
	IdP         string            `json:"idp,omitempty"`
	Users       []m365.UserResult `json:"users,omitempty"`
	Teams       []m365.TeamResult `json:"teams,omitempty"`
	LastSync    time.Time         `json:"lastSync,omitzero"`
	Login       *LoginPrompt      `json:"login,omitempty"`
	Syncing     bool              `json:"syncing"`
	SyncMessage string            `json:"syncMessage,omitempty"`
	SyncError   string            `json:"syncError,omitempty"`
}

// LoginPrompt is shown while the conductor waits for the administrator's sign-in.
type LoginPrompt struct {
	Code    string    `json:"code"`
	URL     string    `json:"url"`
	Expires time.Time `json:"expires"`
}

// Deps is what the capability needs from the conductor.
type Deps interface {
	// Site is the site the steps work with.
	Site(ctx context.Context, sc *plan.StepContext) (*conductor.Site, error)
	// SecretValue and SetSecret read and write the conductor's secrets.
	SecretValue(name string) string
	SetSecret(name, value string) (string, error)
	// CompanyClient is an HTTP client that trusts the company's CA.
	CompanyClient(s *conductor.Site) (*http.Client, error)
	VaultPut(ctx context.Context, s *conductor.Site, path string, e vault.Entry) error
	// UpdateDNS gives the internal DNS the tenant's records.
	UpdateDNS(ctx context.Context, sc *plan.StepContext) error
	// Directory is the company's directory.
	Directory() (useradmin.Directory, error)
}

// Capability is the Microsoft 365 capability. Login, Graph and HTTP are empty in
// production and redirected in tests.
type Capability struct {
	Deps  Deps
	Store *Store
	Login string
	Graph string
	HTTP  *http.Client
	Sleep func(context.Context, time.Duration) error
	// Directory replaces the directory in tests.
	Directory func() (useradmin.Directory, error)
	// IdP replaces the identity service's address and a client that trusts it,
	// in tests.
	IdP func() (issuer string, hc *http.Client, err error)
}

func (cp *Capability) directory() (useradmin.Directory, error) {
	if cp.Directory != nil {
		return cp.Directory()
	}
	return cp.Deps.Directory()
}

// DNSRecords are the records the internal DNS should have for M365.
func (cp *Capability) DNSRecords() []m365.DNSRecord {
	if cp == nil {
		return nil
	}
	return cp.Store.dnsRecords()
}

// Store saves State.
type Store struct {
	path string
	mu   sync.Mutex
	s    State
}

func OpenStore(stateDir string) (*Store, error) {
	st := &Store{path: filepath.Join(stateDir, "m365.json")}
	b, err := os.ReadFile(st.path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &st.s); err != nil {
		return nil, err
	}
	st.s.Syncing, st.s.Login = false, nil
	// Actions an older conductor saved in Swedish.
	for i, u := range st.s.Users {
		if a, ok := m365.LegacyActions[u.Action]; ok {
			st.s.Users[i].Action = a
		} else if u.Action == "finns inte i katalogen" {
			st.s.Users[i].Action = NotInDirectory
		}
	}
	return st, nil
}

// Get gives a copy of the state.
func (m *Store) Get() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.s
	s.Records = slices.Clone(s.Records)
	s.Users = slices.Clone(s.Users)
	s.Teams = slices.Clone(s.Teams)
	return s
}

// Update changes the state and saves it.
func (m *Store) Update(f func(*State)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(&m.s)
	b, err := json.MarshalIndent(m.s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(m.path+".tmp", m.path)
}

// dnsRecords are the records the internal DNS should have for M365.
func (m *Store) dnsRecords() []m365.DNSRecord {
	if m == nil {
		return nil
	}
	s := m.Get()
	if !s.Enabled {
		return nil
	}
	return s.Records
}

// Steps are the capability's plan steps.
func (cp *Capability) Steps() []plan.Step {
	return []plan.Step{
		// The choice is made early, but the sign-in at Microsoft waits until the
		// router gives the conductor internet (#98).
		{ID: "m365val", Title: "Microsoft 365: choice", DependsOn: []string{"foretag"}, Run: cp.choose},
		{ID: "m365", Title: "Microsoft 365: connect the tenant", DependsOn: []string{"m365val", "router"}, Run: cp.setup},
		{ID: "m365doman", Title: "Microsoft 365: domain and email", DependsOn: []string{"m365", "dns"}, Run: cp.domain},
		{ID: "m365anvandare", Title: "Microsoft 365: users and licences", DependsOn: []string{"m365doman", "ldap", "vault"}, Run: cp.users},
		{ID: "m365team", Title: "Microsoft 365: Teams and SharePoint", DependsOn: []string{"m365anvandare"}, Run: cp.teams},
		{ID: "m365passkey", Title: "Microsoft 365: sign-in with passkey", DependsOn: []string{"m365anvandare", "idp"}, Run: cp.federation},
	}
}

func (cp *Capability) httpClient() *http.Client {
	if cp.HTTP != nil {
		return cp.HTTP
	}
	return &http.Client{Timeout: time.Minute}
}

func (cp *Capability) loginURL() string {
	if cp.Login != "" {
		return cp.Login
	}
	return m365.LoginURL
}

// Client is a Graph client with the conductor's app.
func (cp *Capability) Client() (*m365.Client, error) {
	s := cp.Store.Get()
	secret := cp.Deps.SecretValue(SecretName)
	if s.TenantID == "" || s.ClientID == "" || secret == "" {
		return nil, errors.New("the conductor is not connected to a Microsoft 365 tenant")
	}
	app := m365.AppCredentials{TenantID: s.TenantID, ClientID: s.ClientID, Secret: secret}
	return &m365.Client{HTTP: cp.httpClient(), Graph: cp.Graph, Token: app.TokenSource(cp.httpClient(), cp.loginURL())}, nil
}

// Enabled is true if the technician chose M365.
func Enabled(ctx context.Context, sc *plan.StepContext) (bool, error) {
	v, err := conductor.Answer(ctx, sc, "m365.choice")
	return v == Yes, err
}

// choose asks whether the company should use Microsoft 365.
func (cp *Capability) choose(ctx context.Context, sc *plan.StepContext) error {
	val, err := sc.Ask(ctx, plan.Question{
		ID:      "m365.choice",
		Prompt:  "Should the company use Microsoft 365 (email, Teams and SharePoint)?",
		Help:    "You get the tenant and the licences from Microsoft yourselves; the conductor handles the rest. With M365 the Windows computers can be joined to Entra ID. Without M365 only the company's own services are used. The sign-in at Microsoft happens when the router gives the conductor internet access.",
		Choices: []string{"No", Yes},
	})
	if err != nil {
		return err
	}
	if err := cp.Store.Update(func(s *State) { s.Enabled = val == Yes }); err != nil {
		return err
	}
	if val != Yes {
		sc.Progress(1, "Microsoft 365 is not used.")
	} else {
		sc.Progress(1, "Microsoft 365 is connected when the router gives the conductor internet access.")
	}
	return nil
}

// InternetWait is how long the m365 step waits for internet before giving up.
var InternetWait = 10 * time.Minute

// waitInternet waits until the conductor reaches Microsoft's sign-in. The
// conductor goes out to the internet through the router (gateway .1), so it
// may take a while after the router step is done.
func (cp *Capability) waitInternet(ctx context.Context, sc *plan.StepContext) error {
	deadline := time.Now().Add(InternetWait)
	for first := true; ; first = false {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodHead, cp.loginURL(), nil)
		if err != nil {
			cancel()
			return err
		}
		resp, err := cp.httpClient().Do(req)
		cancel()
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the conductor cannot reach Microsoft (%v). Check that the conductor has the router's address (.1) as gateway and DNS and that the router reaches the internet through the WAN card (test it on the Internet page), then try again", err)
		}
		if first {
			sc.Log.Info("waiting for internet for Microsoft 365", "error", err)
		}
		sc.Progress(0.05, "Microsoft 365 waits until the conductor reaches the internet through the router")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func (cp *Capability) setup(ctx context.Context, sc *plan.StepContext) error {
	on, err := Enabled(ctx, sc)
	if err != nil {
		return err
	}
	if !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return nil
	}
	if err := cp.waitInternet(ctx, sc); err != nil {
		return err
	}
	var tenantID string
	tenant, err := sc.Ask(ctx, plan.Question{
		ID:     "m365.tenant",
		Prompt: "What is the company's Microsoft 365 tenant called?",
		Help: "Create the tenant at https://www.microsoft.com/microsoft-365/business and buy licences, for example Microsoft 365 Business Premium (which also gives Intune for the Windows computers). " +
			"Choose a name like example.onmicrosoft.com and create a global administrator. Enter the tenant's name when it is ready.",
		Validate: func(v string) error {
			v = strings.ToLower(strings.TrimSpace(v))
			if err := m365.ValidTenantDomain(v); err != nil {
				return err
			}
			id, err := m365.TenantID(ctx, cp.httpClient(), cp.loginURL(), v)
			tenantID = id
			return err
		},
	})
	if err != nil {
		return err
	}
	tenant = strings.ToLower(strings.TrimSpace(tenant))
	company, _ := conductor.Answer(ctx, sc, "company.name")

	// Already connected (for example after a restart)?
	if c, err := cp.Client(); err == nil && cp.Store.Get().Tenant == tenant {
		sc.Progress(0.5, "checking the connection to "+tenant)
		if err := m365.WaitReady(ctx, c, 30*time.Second); err == nil {
			sc.Progress(1, "The conductor is connected to "+tenant+".")
			return nil
		}
	}
	if tenantID == "" {
		if tenantID, err = m365.TenantID(ctx, cp.httpClient(), cp.loginURL(), tenant); err != nil {
			return err
		}
	}

	token, err := cp.deviceLogin(ctx, sc, tenantID)
	if err != nil {
		return err
	}
	sc.Progress(0.6, "creating the conductor's app registration in the tenant")
	admin := &m365.Client{HTTP: cp.httpClient(), Graph: cp.Graph, Token: m365.StaticToken(token)}
	setup, err := m365.CreateApp(ctx, admin, AppName)
	if err != nil {
		return err
	}
	if _, err := cp.Deps.SetSecret(SecretName, setup.App.Secret); err != nil {
		return err
	}
	if err := cp.Store.Update(func(s *State) {
		s.Tenant, s.TenantID, s.ClientID = tenant, setup.App.TenantID, setup.App.ClientID
		s.AdminID, s.AdminUPN, s.Company = setup.AdminID, setup.AdminUPN, company
	}); err != nil {
		return err
	}
	sc.Progress(0.8, "waiting for the app's permissions to take effect at Microsoft (can take a few minutes)")
	c, err := cp.Client()
	if err != nil {
		return err
	}
	if err := m365.WaitReady(ctx, c, 10*time.Minute); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("The conductor is connected to %s with the app %q. Administrator: %s.", tenant, AppName, setup.AdminUPN))
	return nil
}

// deviceLogin lets the technician sign in as global administrator with a
// code. The code is shown as a question that disappears by itself when the
// sign-in is done.
func (cp *Capability) deviceLogin(ctx context.Context, sc *plan.StepContext, tenantID string) (string, error) {
	defer func() { _ = cp.Store.Update(func(s *State) { s.Login = nil }) }()
	for {
		dl, err := m365.StartDeviceLogin(ctx, cp.httpClient(), cp.loginURL(), tenantID, m365.PowerShellClientID, m365.SetupScopes)
		if err != nil {
			return "", err
		}
		_ = cp.Store.Update(func(s *State) {
			s.Login = &LoginPrompt{Code: dl.UserCode, URL: dl.VerificationURI, Expires: dl.Expires}
		})
		sc.Progress(0.3, fmt.Sprintf("waiting for sign-in with the code %s at %s", dl.UserCode, dl.VerificationURI))

		type result struct {
			tok string
			err error
		}
		done := make(chan result, 1)
		finished := make(chan struct{})
		qctx, cancel := context.WithCancel(ctx)
		go func() {
			tok, err := dl.Wait(ctx, cp.Sleep)
			done <- result{tok, err}
			close(finished)
			cancel()
		}()
		_, askErr := sc.Ask(qctx, plan.Question{
			ID:     "m365.signin",
			Prompt: "Sign in to Microsoft 365 as global administrator",
			Help: fmt.Sprintf("Open %s on any computer or phone, enter the code %s and sign in with the tenant's global administrator. Approve the permissions for the whole organisation. This box disappears when the sign-in is done.",
				dl.VerificationURI, dl.UserCode),
			Choices: []string{"I have signed in"},
			Secret:  true,
			Validate: func(string) error {
				select {
				case <-finished:
					return nil
				case <-time.After(15 * time.Second):
					return errors.New("the sign-in is not confirmed by Microsoft yet. Check that the code was entered correctly and try again")
				}
			},
		})
		cancel()
		if askErr != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		r := <-done
		if errors.Is(r.err, m365.ErrLoginExpired) {
			continue // new code
		}
		return r.tok, r.err
	}
}

func (cp *Capability) domain(ctx context.Context, sc *plan.StepContext) error {
	if on, err := Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	s, err := cp.Deps.Site(ctx, sc)
	if err != nil {
		return err
	}
	c, err := cp.Client()
	if err != nil {
		return err
	}
	sc.Progress(0.1, "adding "+s.Domain+" to the tenant")
	d, err := c.EnsureDomain(ctx, s.Domain)
	if err != nil {
		return err
	}
	if err := cp.Store.Update(func(st *State) { st.Domain, st.Verified, st.Company = s.Domain, d.IsVerified, s.Company }); err != nil {
		return err
	}
	if !d.IsVerified {
		rec, err := c.VerificationRecord(ctx, s.Domain)
		if err != nil {
			return err
		}
		_ = cp.Store.Update(func(st *State) { st.VerifyRecord = &rec })
		if _, err := sc.Ask(ctx, plan.Question{
			ID:     "m365.verification",
			Prompt: fmt.Sprintf("Add a TXT record for %s at your DNS provider", s.Domain),
			Help: fmt.Sprintf("Microsoft needs to see that the company owns the domain. Add the record wherever the domain's public DNS is managed (where the domain is registered):\n\nName: @ (%s)\nType: TXT\nValue: %s\nTTL: 3600\n\nAnswer when the record is added. It can take a few minutes before it shows.",
				rec.Name, rec.Value),
			Choices: []string{"The record is added"},
			Validate: func(string) error {
				ok, err := c.VerifyDomain(ctx, s.Domain)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("the record is not visible to Microsoft yet; DNS changes can take a while, try again in a few minutes")
				}
				return nil
			},
		}); err != nil {
			return err
		}
		if ok, err := c.VerifyDomain(ctx, s.Domain); err != nil || !ok {
			return fmt.Errorf("the domain %s is not verified at Microsoft: %v", s.Domain, err)
		}
	}
	sc.Progress(0.5, "the domain is verified, turning on email, Teams and Intune for it")
	if err := c.ConfigureDomain(ctx, s.Domain); err != nil {
		return err
	}
	recs, err := c.ServiceRecords(ctx, s.Domain)
	if err != nil {
		return err
	}
	if err := cp.Store.Update(func(st *State) { st.Verified, st.Records = true, recs }); err != nil {
		return err
	}

	sc.Progress(0.6, "adding the records to the internal DNS")
	if err := cp.Deps.UpdateDNS(ctx, sc); err != nil {
		return fmt.Errorf("update internal DNS: %w", err)
	}

	var lines []string
	for _, r := range recs {
		lines = append(lines, fmt.Sprintf("%s  %s  %s", r.Name, r.Type, r.Value))
	}
	if _, err := sc.Ask(ctx, plan.Question{
		ID:     "m365.dnsrecords",
		Prompt: fmt.Sprintf("Add Microsoft's DNS records for %s at your DNS provider", s.Domain),
		Help: "These records are needed for email to reach Microsoft 365 and for Windows to find Entra ID. The internal DNS already has them. The records are also on the Microsoft 365 page.\n\n" +
			strings.Join(lines, "\n") + "\n\nIf the domain already has MX or SPF records for an old email service, they should be replaced.",
		Choices: []string{"The records are added", DNSLater},
	}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("%s is verified and the default domain in Microsoft 365, with %d DNS records.", s.Domain, len(recs)))
	return nil
}

func (cp *Capability) users(ctx context.Context, sc *plan.StepContext) error {
	if on, err := Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	s, err := cp.Deps.Site(ctx, sc)
	if err != nil {
		return err
	}
	c, err := cp.Client()
	if err != nil {
		return err
	}
	// The client secret was perhaps created after the vault step.
	if err := cp.Deps.VaultPut(ctx, s, "tjanster/m365/klienthemlighet", vault.Entry{Value: cp.Deps.SecretValue(SecretName), Note: "the conductor's app in Microsoft 365"}); err != nil {
		return fmt.Errorf("put the app's secret in the vault: %w", err)
	}

	skus, err := c.SKUs(ctx)
	if err != nil {
		return err
	}
	choices := []string{}
	byChoice := map[string]m365.SKU{}
	for _, k := range skus {
		ch := fmt.Sprintf("%s (%d of %d free)", k.PartNumber, k.Free(), k.Enabled)
		choices = append(choices, ch)
		byChoice[ch] = k
	}
	choices = append(choices, NoLicense)
	lic, err := sc.Ask(ctx, plan.Question{
		ID:      "m365.license",
		Prompt:  "Which licence should the users get in Microsoft 365?",
		Help:    "All active users in the directory get the licence. Without a licence they get accounts but no email or Teams.",
		Choices: choices,
	})
	if err != nil {
		return err
	}
	loc, err := sc.Ask(ctx, plan.Question{
		ID:       "m365.country",
		Prompt:   "In which country are the licences used?",
		Help:     "Microsoft requires a country code to assign licences.",
		Default:  "SE",
		Validate: m365.ValidUsageLocation,
	})
	if err != nil {
		return err
	}
	// A choice saved before a restart may have got new numbers.
	sku, ok := byChoice[lic]
	if !ok && lic != NoLicense {
		name, _, _ := strings.Cut(lic, " ")
		for _, k := range skus {
			if k.PartNumber == name {
				sku, ok = k, true
			}
		}
		if !ok {
			return fmt.Errorf("the licence %s no longer exists in the tenant", name)
		}
	}
	pk, err := sc.Ask(ctx, plan.Question{
		ID:     "m365.passkey",
		Prompt: "Should the users sign in to Microsoft 365 with their passkey?",
		Help: "Then everyone signs in to Microsoft 365 the same way as in the other apps, via the company sign-in (" + s.Issuer() + "), and has no password of their own at Microsoft. " +
			"The domain is federated to the identity service. It must then be reachable wherever the users sign in to Microsoft 365: at the office, or from home over VPN. " +
			"The administrator on the onmicrosoft.com domain always signs in at Microsoft and can turn off the federation if the identity service is not working.",
		Choices: []string{PasskeyYes, PasskeyNo},
	})
	if err != nil {
		return err
	}
	if err := cp.Store.Update(func(st *State) {
		st.SKU, st.SKUName, st.UsageLocation, st.Passkey = sku.ID, sku.PartNumber, loc, pk == PasskeyYes
	}); err != nil {
		return err
	}
	res, err := cp.SyncUsers(ctx, func(f float64, msg string) { sc.Progress(f, msg) })
	if err != nil {
		return err
	}
	var created, failed int
	for _, r := range res {
		switch {
		case r.Error != "":
			failed++
		case r.Action == m365.Created:
			created++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d users could not be synced, see the Microsoft 365 page", failed, len(res))
	}
	if cp.Store.Get().Passkey {
		sc.Progress(1, fmt.Sprintf("%d users synced to Microsoft 365, %d new. They sign in with their passkey when the domain is federated.", len(res), created))
		return nil
	}
	sc.Progress(1, fmt.Sprintf("%d users synced to Microsoft 365, %d new. The initial passwords are on the Microsoft 365 page.", len(res), created))
	return nil
}

// identityService gives the identity service's address and a client that trusts it.
func (cp *Capability) identityService(ctx context.Context, sc *plan.StepContext) (string, *http.Client, error) {
	if cp.IdP != nil {
		return cp.IdP()
	}
	s, err := cp.Deps.Site(ctx, sc)
	if err != nil {
		return "", nil, err
	}
	hc, err := cp.Deps.CompanyClient(s)
	return s.Issuer(), hc, err
}

// idpSigningCert reads the identity service's signing certificate from its
// SAML metadata.
func idpSigningCert(ctx context.Context, hc *http.Client, issuer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/saml/metadata", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the identity service is not responding: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the identity service metadata: %s", resp.Status)
	}
	var md struct {
		Certs []string `xml:"IDPSSODescriptor>KeyDescriptor>KeyInfo>X509Data>X509Certificate"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&md); err != nil {
		return nil, fmt.Errorf("the identity service metadata: %w", err)
	}
	if len(md.Certs) == 0 {
		return nil, errors.New("the identity service metadata has no certificate")
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(md.Certs[0]), ""))
	if err != nil {
		return nil, err
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, fmt.Errorf("the identity service certificate: %w", err)
	}
	return der, nil
}

// federation federates the company's domain to the identity service, so
// the users sign in to Microsoft 365 with their passkey (ADR 0011). If the
// technician answered no, an earlier federation is removed.
func (cp *Capability) federation(ctx context.Context, sc *plan.StepContext) error {
	if on, err := Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	st := cp.Store.Get()
	c, err := cp.Client()
	if err != nil {
		return err
	}
	if !st.Passkey {
		if on, err := c.Federated(ctx, st.Domain); err != nil {
			return err
		} else if on {
			sc.Progress(0.5, "removing the federation of "+st.Domain)
			if err := c.Unfederate(ctx, st.Domain); err != nil {
				return err
			}
		}
		_ = cp.Store.Update(func(s *State) { s.Federated, s.IdP = false, "" })
		sc.Progress(1, "The users sign in to Microsoft 365 with their own passwords.")
		return nil
	}
	issuer, hc, err := cp.identityService(ctx, sc)
	if err != nil {
		return err
	}
	sc.Progress(0.2, "getting the identity service signing certificate")
	cert, err := idpSigningCert(ctx, hc, issuer)
	if err != nil {
		return err
	}
	sc.Progress(0.5, fmt.Sprintf("federating %s to %s", st.Domain, issuer))
	if err := c.Federate(ctx, st.Domain, m365.Federation{
		DisplayName: st.Company, IssuerURI: idp.SAMLEntityID(issuer), SignInURI: issuer + "/saml/sso",
		SignOutURI: issuer + "/logout", SigningCert: cert,
	}); err != nil {
		return err
	}
	if err := cp.Store.Update(func(s *State) { s.Federated, s.IdP = true, issuer }); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("The users sign in to Microsoft 365 with their passkey via %s. It can take a while before Microsoft starts sending them there.", issuer))
	return nil
}

func (cp *Capability) teams(ctx context.Context, sc *plan.StepContext) error {
	if on, err := Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	res, err := cp.SyncTeams(ctx, func(f float64, msg string) { sc.Progress(f, msg) })
	if err != nil {
		return err
	}
	var names []string
	for _, t := range res {
		names = append(names, t.Name)
	}
	sc.Progress(1, fmt.Sprintf("Teams with SharePoint site: %s.", strings.Join(names, ", ")))
	return nil
}

// SyncUsers syncs the directory's users to the tenant and saves the
// initial passwords for new accounts.
func (cp *Capability) SyncUsers(ctx context.Context, progress func(float64, string)) ([]m365.UserResult, error) {
	st := cp.Store.Get()
	if !st.Enabled || !st.Verified {
		return nil, errors.New("the Microsoft 365 option is not fully configured")
	}
	c, err := cp.Client()
	if err != nil {
		return nil, err
	}
	dir, err := cp.directory()
	if err != nil {
		return nil, err
	}
	lu, err := dir.Users(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the directory: %w", err)
	}
	users := make([]m365.User, 0, len(lu))
	for _, u := range lu {
		users = append(users, m365.User{UID: u.UID, GivenName: u.GivenName, Surname: u.Surname, DisplayName: u.DisplayName, Disabled: u.Disabled})
	}
	progress(0.3, fmt.Sprintf("syncing %d users to Microsoft 365", len(users)))
	res, err := c.SyncUsers(ctx, users, m365.SyncOptions{
		Domain: st.Domain, UsageLocation: st.UsageLocation, SKU: st.SKU, NewPassword: newPassword, Federated: st.Passkey,
	})
	for _, r := range res {
		if r.Password != "" {
			if _, err := cp.Deps.SetSecret(passwordPrefix+r.UID, r.Password); err != nil {
				return nil, err
			}
		}
	}
	var merged []m365.UserResult
	if uerr := cp.Store.Update(func(s *State) {
		s.Users = mergeUsers(s.Users, res)
		s.LastSync = time.Now()
		merged = slices.Clone(s.Users)
	}); uerr != nil {
		return nil, uerr
	}
	if err != nil {
		return res, err
	}
	// Accounts removed from the directory are blocked and signed out.
	for _, u := range merged {
		if u.Action != NotInDirectory || u.ID == "" {
			continue
		}
		progress(0.9, "blocking "+u.UPN+", who is not in the directory")
		berr := c.Block(ctx, u.ID)
		_ = cp.Store.Update(func(s *State) {
			for i := range s.Users {
				if s.Users[i].UID == u.UID {
					if berr != nil {
						s.Users[i].Error = berr.Error()
					} else {
						s.Users[i].Action = m365.Blocked
					}
				}
			}
		})
	}
	return res, nil
}

// mergeUsers lays new results over old ones, so a user who has been removed
// from the directory is still shown.
func mergeUsers(old, cur []m365.UserResult) []m365.UserResult {
	out := slices.Clone(cur)
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(c m365.UserResult) bool { return c.UID == o.UID }) {
			if o.Action != m365.Blocked && o.Action != m365.Deleted {
				o.Action = NotInDirectory
			}
			o.Error = ""
			out = append(out, o)
		}
	}
	return out
}

// newPassword gives an initial password that meets Microsoft's requirements
// (three of four character classes): lower-case letters, digits and hyphens.
func newPassword() string {
	for {
		p := useradmin.GeneratePassword()
		if strings.ContainsAny(p, "0123456789") {
			return p
		}
	}
}

// SyncTeams creates one team for the whole company and one per group in
// the directory (except the administrators' group).
func (cp *Capability) SyncTeams(ctx context.Context, progress func(float64, string)) ([]m365.TeamResult, error) {
	st := cp.Store.Get()
	if !st.Enabled || st.AdminID == "" {
		return nil, errors.New("the Microsoft 365 option is not fully configured")
	}
	c, err := cp.Client()
	if err != nil {
		return nil, err
	}
	dir, err := cp.directory()
	if err != nil {
		return nil, err
	}
	groups, err := dir.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the directory: %w", err)
	}
	ids := map[string]string{}
	var everyone []string
	for _, u := range st.Users {
		if u.ID != "" && u.Action != NotInDirectory && u.Action != m365.Blocked && u.Action != m365.Deleted {
			ids[u.UID] = u.ID
			everyone = append(everyone, u.ID)
		}
	}
	company := st.Company
	if company == "" {
		company = "Alla"
	}
	teams := []m365.Team{{Name: company, MailNickname: "alla", Description: "Everyone at " + company, MemberIDs: everyone}}
	for _, g := range groups {
		if g.CN == conductor.AdminGroup {
			continue
		}
		t := m365.Team{Name: g.CN, Description: g.Description}
		for _, m := range g.Members {
			if id := ids[m]; id != "" {
				t.MemberIDs = append(t.MemberIDs, id)
			}
		}
		teams = append(teams, t)
	}
	var out []m365.TeamResult
	for i, t := range teams {
		t.OwnerIDs = []string{st.AdminID}
		progress(float64(i)/float64(len(teams)), "creating the team "+t.Name)
		r, err := c.EnsureTeam(ctx, t, func(msg string) { progress(float64(i)/float64(len(teams)), msg) })
		if err != nil {
			return out, err
		}
		out = append(out, *r)
		_ = cp.Store.Update(func(s *State) {
			s.Teams = slices.DeleteFunc(s.Teams, func(x m365.TeamResult) bool { return x.GroupID == r.GroupID })
			s.Teams = append(s.Teams, *r)
		})
	}
	return out, nil
}

// PageUser is a user on the M365 page, with the initial password while the
// users sign in with passwords.
type PageUser struct {
	m365.UserResult
	Password string `json:"password,omitempty"`
}

// Page is what the M365 page shows.
type Page struct {
	State
	Users []PageUser `json:"users"`
}

// Page gives the M365 page's state.
func (cp *Capability) Page() Page {
	s := cp.Store.Get()
	users := make([]PageUser, 0, len(s.Users))
	for _, u := range s.Users {
		pw := ""
		if !s.Passkey {
			pw = cp.Deps.SecretValue(passwordPrefix + u.UID)
		}
		users = append(users, PageUser{u, pw})
	}
	return Page{s, users}
}

// ErrNotReady is returned when a sync cannot start: Microsoft 365 is not set
// up, or a sync is already running.
var ErrNotReady = errors.New("the Microsoft 365 option is not ready to sync, or a sync is already running")

// ErrNotBlocked is returned when an account that is not blocked is to be deleted.
var ErrNotBlocked = errors.New("only blocked accounts that have been removed from the directory can be deleted")

// StartSync starts syncing users and teams in the background.
func (cp *Capability) StartSync() error {
	started := false
	if err := cp.Store.Update(func(s *State) {
		if s.Syncing || !s.Enabled || !s.Verified || s.AdminID == "" {
			return
		}
		s.Syncing, s.SyncError, s.SyncMessage, started = true, "", "starting", true
	}); err != nil {
		return err
	}
	if !started {
		return ErrNotReady
	}
	go cp.syncAll()
	return nil
}

// DeleteBlocked deletes a blocked account (removed from the directory) in the
// tenant. Microsoft keeps it for 30 days.
func (cp *Capability) DeleteBlocked(ctx context.Context, uid string) error {
	var id string
	for _, u := range cp.Store.Get().Users {
		if u.UID == uid && u.Action == m365.Blocked {
			id = u.ID
		}
	}
	if id == "" {
		return ErrNotBlocked
	}
	c, err := cp.Client()
	if err != nil {
		return &graphError{err}
	}
	if err := c.DeleteUser(ctx, id); err != nil {
		return &graphError{err}
	}
	return cp.Store.Update(func(s *State) {
		for i := range s.Users {
			if s.Users[i].UID == uid {
				s.Users[i].Action = m365.Deleted
			}
		}
	})
}

// graphError is an error from Microsoft Graph.
type graphError struct{ err error }

func (e *graphError) Error() string { return e.err.Error() }
func (e *graphError) Unwrap() error { return e.err }

// API is the GUI's API for the M365 page. It only translates HTTP.
func (cp *Capability) API() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/m365", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, cp.Page())
	})
	mux.HandleFunc("POST /api/m365/synk", func(w http.ResponseWriter, _ *http.Request) {
		switch err := cp.StartSync(); {
		case errors.Is(err, ErrNotReady):
			httpjson.Error(w, http.StatusConflict, err)
		case err != nil:
			httpjson.Error(w, http.StatusInternalServerError, err)
		default:
			httpjson.Write(w, http.StatusAccepted, map[string]bool{"started": true})
		}
	})
	mux.HandleFunc("POST /api/m365/anvandare/{uid}/ta-bort", func(w http.ResponseWriter, r *http.Request) {
		var ge *graphError
		switch err := cp.DeleteBlocked(r.Context(), r.PathValue("uid")); {
		case errors.Is(err, ErrNotBlocked):
			httpjson.Error(w, http.StatusConflict, err)
		case errors.As(err, &ge):
			httpjson.Error(w, http.StatusBadGateway, err)
		case err != nil:
			httpjson.Error(w, http.StatusInternalServerError, err)
		default:
			httpjson.Write(w, http.StatusOK, map[string]bool{"deleted": true})
		}
	})
	return mux
}

// syncAll syncs users and teams in the background, started from the GUI.
func (cp *Capability) syncAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	progress := func(_ float64, msg string) {
		_ = cp.Store.Update(func(s *State) { s.SyncMessage = msg })
	}
	_, err := cp.SyncUsers(ctx, progress)
	if err == nil {
		_, err = cp.SyncTeams(ctx, progress)
	}
	_ = cp.Store.Update(func(s *State) {
		s.Syncing, s.SyncMessage = false, ""
		if err != nil {
			s.SyncError = err.Error()
		}
	})
}
