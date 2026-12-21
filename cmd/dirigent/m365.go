package main

// Microsoft 365 som tillval. Teknikern skaffar tenanten och licenserna;
// dirigenten loggar in med enhetskod, skapar en egen appregistrering och
// sköter sedan domän, användare och Teams via Microsoft Graph. Se ADR 0008.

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

	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/useradmin"
)

const (
	m365AppName = "EmergencyCompany dirigent"
	// m365Secret är appens klienthemlighet bland dirigentens hemligheter.
	m365Secret = "m365.klienthemlighet"
	// m365PasswordPrefix följs av användarnamnet: startlösenordet i M365.
	m365PasswordPrefix = "m365.startlosenord."
	m365Yes            = "Yes"
	noLicense          = "No licence"
	// Svaren på frågan m365.passkey.
	m365PasskeyYes = "Yes, with a passkey via the company sign-in"
	m365PasskeyNo  = "No, with their own passwords in Microsoft 365"
	// notInDirectory är en användare som tagits bort ur katalogen men ännu
	// inte spärrats i tenanten.
	notInDirectory = "not in the directory"
)

// m365State är det dirigenten vet om tenanten. Det sparas i m365.json och
// visas på GUI:ts M365-sida.
type m365State struct {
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
	// Passkey är teknikerns val att användarna loggar in i M365 med sin
	// passkey via identitetstjänsten. Federated är sant när domänen är
	// federerad hos Microsoft.
	Passkey     bool              `json:"passkey"`
	Federated   bool              `json:"federated"`
	IdP         string            `json:"idp,omitempty"`
	Users       []m365.UserResult `json:"users,omitempty"`
	Teams       []m365.TeamResult `json:"teams,omitempty"`
	LastSync    time.Time         `json:"lastSync,omitzero"`
	Login       *m365LoginPrompt  `json:"login,omitempty"`
	Syncing     bool              `json:"syncing"`
	SyncMessage string            `json:"syncMessage,omitempty"`
	SyncError   string            `json:"syncError,omitempty"`
}

// m365LoginPrompt visas medan dirigenten väntar på administratörens inloggning.
type m365LoginPrompt struct {
	Code    string    `json:"code"`
	URL     string    `json:"url"`
	Expires time.Time `json:"expires"`
}

// m365Env är det M365-stegen behöver. Login, Graph och HTTP är tomma i
// drift och pekas om i tester.
type m365Env struct {
	Store *m365Store
	Login string
	Graph string
	HTTP  *http.Client
	Sleep func(context.Context, time.Duration) error
	// Directory ersätter katalogen i tester.
	Directory func() (useradmin.Directory, error)
	// IdP ersätter identitetstjänstens adress och en klient som litar på
	// den, i tester.
	IdP func() (issuer string, hc *http.Client, err error)
}

func (env *Env) m365Directory() (useradmin.Directory, error) {
	if env.M365.Directory != nil {
		return env.M365.Directory()
	}
	return env.Katalog.Directory()
}

// m365Records är posterna som den interna DNS:en ska ha för M365.
func (env *Env) m365Records() []m365.DNSRecord {
	if env.M365 == nil {
		return nil
	}
	return env.M365.Store.dnsRecords()
}

// m365Store sparar m365State.
type m365Store struct {
	path string
	mu   sync.Mutex
	s    m365State
}

func openM365(stateDir string) (*m365Store, error) {
	st := &m365Store{path: filepath.Join(stateDir, "m365.json")}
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
	// Åtgärder som en äldre dirigent sparade på svenska.
	for i, u := range st.s.Users {
		if a, ok := m365.LegacyActions[u.Action]; ok {
			st.s.Users[i].Action = a
		} else if u.Action == "finns inte i katalogen" {
			st.s.Users[i].Action = notInDirectory
		}
	}
	return st, nil
}

// get ger en kopia av tillståndet.
func (m *m365Store) get() m365State {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.s
	s.Records = slices.Clone(s.Records)
	s.Users = slices.Clone(s.Users)
	s.Teams = slices.Clone(s.Teams)
	return s
}

// update ändrar tillståndet och sparar det.
func (m *m365Store) update(f func(*m365State)) error {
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

// dnsRecords är posterna som den interna DNS:en ska ha för M365.
func (m *m365Store) dnsRecords() []m365.DNSRecord {
	if m == nil {
		return nil
	}
	s := m.get()
	if !s.Enabled {
		return nil
	}
	return s.Records
}

func m365Steps(env *Env) []plan.Step {
	return []plan.Step{
		// Valet görs tidigt, men inloggningen hos Microsoft väntar tills
		// routern ger dirigenten internet (#98).
		{ID: "m365val", Title: "Microsoft 365: choice", DependsOn: []string{"foretag"}, Run: env.m365Choose},
		{ID: "m365", Title: "Microsoft 365: connect the tenant", DependsOn: []string{"m365val", "router"}, Run: env.m365Setup},
		{ID: "m365doman", Title: "Microsoft 365: domain and email", DependsOn: []string{"m365", "dns"}, Run: env.m365Domain},
		{ID: "m365anvandare", Title: "Microsoft 365: users and licences", DependsOn: []string{"m365doman", "ldap", "valv"}, Run: env.m365Users},
		{ID: "m365team", Title: "Microsoft 365: Teams and SharePoint", DependsOn: []string{"m365anvandare"}, Run: env.m365Teams},
		{ID: "m365passkey", Title: "Microsoft 365: sign-in with passkey", DependsOn: []string{"m365anvandare", "idp"}, Run: env.m365Federation},
	}
}

func (env *Env) m365HTTP() *http.Client {
	if env.M365.HTTP != nil {
		return env.M365.HTTP
	}
	return &http.Client{Timeout: time.Minute}
}

func (env *Env) m365Login() string {
	if env.M365.Login != "" {
		return env.M365.Login
	}
	return m365.LoginURL
}

// m365Client är en Graph-klient med dirigentens app.
func (env *Env) m365Client() (*m365.Client, error) {
	s := env.M365.Store.get()
	secret := env.Secrets.value(m365Secret)
	if s.TenantID == "" || s.ClientID == "" || secret == "" {
		return nil, errors.New("the conductor is not connected to a Microsoft 365 tenant")
	}
	app := m365.AppCredentials{TenantID: s.TenantID, ClientID: s.ClientID, Secret: secret}
	return &m365.Client{HTTP: env.m365HTTP(), Graph: env.M365.Graph, Token: app.TokenSource(env.m365HTTP(), env.m365Login())}, nil
}

// m365Enabled är sant om teknikern valt M365.
func m365Enabled(ctx context.Context, sc *plan.StepContext) (bool, error) {
	v, err := answer(ctx, sc, "m365.val")
	return v == m365Yes, err
}

// m365Choose frågar om företaget ska använda Microsoft 365.
func (env *Env) m365Choose(ctx context.Context, sc *plan.StepContext) error {
	val, err := sc.Ask(ctx, plan.Question{
		ID:      "m365.val",
		Prompt:  "Should the company use Microsoft 365 (email, Teams and SharePoint)?",
		Help:    "You get the tenant and the licences from Microsoft yourselves; the conductor handles the rest. With M365 the Windows computers can be joined to Entra ID. Without M365 only the company's own services are used. The sign-in at Microsoft happens when the router gives the conductor internet access.",
		Choices: []string{"No", m365Yes},
	})
	if err != nil {
		return err
	}
	if err := env.M365.Store.update(func(s *m365State) { s.Enabled = val == m365Yes }); err != nil {
		return err
	}
	if val != m365Yes {
		sc.Progress(1, "Microsoft 365 is not used.")
	} else {
		sc.Progress(1, "Microsoft 365 is connected when the router gives the conductor internet access.")
	}
	return nil
}

// m365Wait är hur länge m365-steget väntar på internet innan det ger upp.
var m365Wait = 10 * time.Minute

// waitInternet väntar tills dirigenten når Microsofts inloggning. Dirigenten
// går ut på internet genom routern (gateway .1), så det kan dröja en stund
// efter att routersteget är klart.
func (env *Env) waitInternet(ctx context.Context, sc *plan.StepContext) error {
	deadline := time.Now().Add(m365Wait)
	for first := true; ; first = false {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodHead, env.m365Login(), nil)
		if err != nil {
			cancel()
			return err
		}
		resp, err := env.m365HTTP().Do(req)
		cancel()
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the conductor cannot reach Microsoft (%v). Check that the conductor has the router's address (.1) as gateway and DNS and that the router reaches the internet through the WAN card, then try again", err)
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

func (env *Env) m365Setup(ctx context.Context, sc *plan.StepContext) error {
	on, err := m365Enabled(ctx, sc)
	if err != nil {
		return err
	}
	if !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return nil
	}
	if err := env.waitInternet(ctx, sc); err != nil {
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
			id, err := m365.TenantID(ctx, env.m365HTTP(), env.m365Login(), v)
			tenantID = id
			return err
		},
	})
	if err != nil {
		return err
	}
	tenant = strings.ToLower(strings.TrimSpace(tenant))
	company, _ := answer(ctx, sc, "foretag.namn")

	// Redan ansluten (till exempel efter en omstart)?
	if c, err := env.m365Client(); err == nil && env.M365.Store.get().Tenant == tenant {
		sc.Progress(0.5, "checking the connection to "+tenant)
		if err := m365.WaitReady(ctx, c, 30*time.Second); err == nil {
			sc.Progress(1, "The conductor is connected to "+tenant+".")
			return nil
		}
	}
	if tenantID == "" {
		if tenantID, err = m365.TenantID(ctx, env.m365HTTP(), env.m365Login(), tenant); err != nil {
			return err
		}
	}

	token, err := env.m365DeviceLogin(ctx, sc, tenantID)
	if err != nil {
		return err
	}
	sc.Progress(0.6, "skapar dirigentens appregistrering i tenanten")
	admin := &m365.Client{HTTP: env.m365HTTP(), Graph: env.M365.Graph, Token: m365.StaticToken(token)}
	setup, err := m365.CreateApp(ctx, admin, m365AppName)
	if err != nil {
		return err
	}
	if _, err := env.Secrets.set(m365Secret, setup.App.Secret); err != nil {
		return err
	}
	if err := env.M365.Store.update(func(s *m365State) {
		s.Tenant, s.TenantID, s.ClientID = tenant, setup.App.TenantID, setup.App.ClientID
		s.AdminID, s.AdminUPN, s.Company = setup.AdminID, setup.AdminUPN, company
	}); err != nil {
		return err
	}
	sc.Progress(0.8, "waiting for the app's permissions to take effect at Microsoft (can take a few minutes)")
	c, err := env.m365Client()
	if err != nil {
		return err
	}
	if err := m365.WaitReady(ctx, c, 10*time.Minute); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("The conductor is connected to %s with the app %q. Administrator: %s.", tenant, m365AppName, setup.AdminUPN))
	return nil
}

// m365DeviceLogin låter teknikern logga in som global administratör med en
// kod. Koden visas som en fråga som försvinner av sig själv när inloggningen
// är klar.
func (env *Env) m365DeviceLogin(ctx context.Context, sc *plan.StepContext, tenantID string) (string, error) {
	defer func() { _ = env.M365.Store.update(func(s *m365State) { s.Login = nil }) }()
	for {
		dl, err := m365.StartDeviceLogin(ctx, env.m365HTTP(), env.m365Login(), tenantID, m365.PowerShellClientID, m365.SetupScopes)
		if err != nil {
			return "", err
		}
		_ = env.M365.Store.update(func(s *m365State) {
			s.Login = &m365LoginPrompt{Code: dl.UserCode, URL: dl.VerificationURI, Expires: dl.Expires}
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
			tok, err := dl.Wait(ctx, env.M365.Sleep)
			done <- result{tok, err}
			close(finished)
			cancel()
		}()
		_, askErr := sc.Ask(qctx, plan.Question{
			ID:     "m365.inloggning",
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
			continue // ny kod
		}
		return r.tok, r.err
	}
}

func (env *Env) m365Domain(ctx context.Context, sc *plan.StepContext) error {
	if on, err := m365Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	c, err := env.m365Client()
	if err != nil {
		return err
	}
	sc.Progress(0.1, "adding "+s.Domain+" i tenanten")
	d, err := c.EnsureDomain(ctx, s.Domain)
	if err != nil {
		return err
	}
	if err := env.M365.Store.update(func(st *m365State) { st.Domain, st.Verified, st.Company = s.Domain, d.IsVerified, s.Company }); err != nil {
		return err
	}
	if !d.IsVerified {
		rec, err := c.VerificationRecord(ctx, s.Domain)
		if err != nil {
			return err
		}
		_ = env.M365.Store.update(func(st *m365State) { st.VerifyRecord = &rec })
		if _, err := sc.Ask(ctx, plan.Question{
			ID:     "m365.verifiering",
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
	if err := env.M365.Store.update(func(st *m365State) { st.Verified, st.Records = true, recs }); err != nil {
		return err
	}

	sc.Progress(0.6, "adding the records to the internal DNS")
	if err := env.dns(ctx, sc); err != nil {
		return fmt.Errorf("update internal DNS: %w", err)
	}

	var lines []string
	for _, r := range recs {
		lines = append(lines, fmt.Sprintf("%s  %s  %s", r.Name, r.Type, r.Value))
	}
	if _, err := sc.Ask(ctx, plan.Question{
		ID:     "m365.dnsposter",
		Prompt: fmt.Sprintf("Add Microsoft's DNS records for %s at your DNS provider", s.Domain),
		Help: "These records are needed for email to reach Microsoft 365 and for Windows to find Entra ID. The internal DNS already has them. The records are also on the Microsoft 365 page.\n\n" +
			strings.Join(lines, "\n") + "\n\nIf the domain already has MX or SPF records for an old email service, they should be replaced.",
		Choices: []string{"The records are added", "I will do it later"},
	}); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("%s is verified and the default domain in Microsoft 365, with %d DNS records.", s.Domain, len(recs)))
	return nil
}

func (env *Env) m365Users(ctx context.Context, sc *plan.StepContext) error {
	if on, err := m365Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	c, err := env.m365Client()
	if err != nil {
		return err
	}
	// Klienthemligheten skapades kanske efter valvsteget.
	if err := env.vaultPut(ctx, s, "tjanster/m365/klienthemlighet", vault.Entry{Value: env.Secrets.value(m365Secret), Note: "dirigentens app i Microsoft 365"}); err != nil {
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
	choices = append(choices, noLicense)
	lic, err := sc.Ask(ctx, plan.Question{
		ID:      "m365.licens",
		Prompt:  "Which licence should the users get in Microsoft 365?",
		Help:    "All active users in the directory get the licence. Without a licence they get accounts but no email or Teams.",
		Choices: choices,
	})
	if err != nil {
		return err
	}
	loc, err := sc.Ask(ctx, plan.Question{
		ID:       "m365.land",
		Prompt:   "In which country are the licences used?",
		Help:     "Microsoft requires a country code to assign licences.",
		Default:  "SE",
		Validate: m365.ValidUsageLocation,
	})
	if err != nil {
		return err
	}
	// Ett val som sparats före en omstart kan ha fått nya siffror.
	sku, ok := byChoice[lic]
	if !ok && lic != noLicense {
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
		Help: "Then everyone signs in to Microsoft 365 the same way as in the other apps, via the company sign-in (" + s.issuer() + "), and has no password of their own at Microsoft. " +
			"The domain is federated to the identity service. It must then be reachable wherever the users sign in to Microsoft 365: at the office, or from home over VPN. " +
			"The administrator on the onmicrosoft.com domain always signs in at Microsoft and can turn off the federation if the identity service is not working.",
		Choices: []string{m365PasskeyYes, m365PasskeyNo},
	})
	if err != nil {
		return err
	}
	if err := env.M365.Store.update(func(st *m365State) {
		st.SKU, st.SKUName, st.UsageLocation, st.Passkey = sku.ID, sku.PartNumber, loc, pk == m365PasskeyYes
	}); err != nil {
		return err
	}
	res, err := env.m365SyncUsers(ctx, func(f float64, msg string) { sc.Progress(f, msg) })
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
	if env.M365.Store.get().Passkey {
		sc.Progress(1, fmt.Sprintf("%d users synced to Microsoft 365, %d new. They sign in with their passkey when the domain is federated.", len(res), created))
		return nil
	}
	sc.Progress(1, fmt.Sprintf("%d users synced to Microsoft 365, %d new. The initial passwords are on the Microsoft 365 page.", len(res), created))
	return nil
}

// m365IdP ger identitetstjänstens adress och en klient som litar på den.
func (env *Env) m365IdP(ctx context.Context, sc *plan.StepContext) (string, *http.Client, error) {
	if env.M365.IdP != nil {
		return env.M365.IdP()
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return "", nil, err
	}
	hc, err := env.companyClient(s)
	return s.issuer(), hc, err
}

// idpSigningCert läser identitetstjänstens signeringscertifikat ur dess
// SAML-metadata.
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

// m365Federation federerar företagets domän till identitetstjänsten, så att
// användarna loggar in i Microsoft 365 med sin passkey (ADR 0011). Svarade
// teknikern nej tas en tidigare federation bort.
func (env *Env) m365Federation(ctx context.Context, sc *plan.StepContext) error {
	if on, err := m365Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	st := env.M365.Store.get()
	c, err := env.m365Client()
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
		_ = env.M365.Store.update(func(s *m365State) { s.Federated, s.IdP = false, "" })
		sc.Progress(1, "The users sign in to Microsoft 365 with their own passwords.")
		return nil
	}
	issuer, hc, err := env.m365IdP(ctx, sc)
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
	if err := env.M365.Store.update(func(s *m365State) { s.Federated, s.IdP = true, issuer }); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("The users sign in to Microsoft 365 with their passkey via %s. It can take a while before Microsoft starts sending them there.", issuer))
	return nil
}

func (env *Env) m365Teams(ctx context.Context, sc *plan.StepContext) error {
	if on, err := m365Enabled(ctx, sc); err != nil || !on {
		sc.Progress(1, "Microsoft 365 is not used.")
		return err
	}
	res, err := env.m365SyncTeams(ctx, func(f float64, msg string) { sc.Progress(f, msg) })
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

// m365SyncUsers synkar katalogens användare till tenanten och sparar
// startlösenorden för nya konton.
func (env *Env) m365SyncUsers(ctx context.Context, progress func(float64, string)) ([]m365.UserResult, error) {
	st := env.M365.Store.get()
	if !st.Enabled || !st.Verified {
		return nil, errors.New("the Microsoft 365 option is not fully configured")
	}
	c, err := env.m365Client()
	if err != nil {
		return nil, err
	}
	dir, err := env.m365Directory()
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
		Domain: st.Domain, UsageLocation: st.UsageLocation, SKU: st.SKU, NewPassword: m365Password, Federated: st.Passkey,
	})
	for _, r := range res {
		if r.Password != "" {
			if _, err := env.Secrets.set(m365PasswordPrefix+r.UID, r.Password); err != nil {
				return nil, err
			}
		}
	}
	var merged []m365.UserResult
	if uerr := env.M365.Store.update(func(s *m365State) {
		s.Users = mergeUsers(s.Users, res)
		s.LastSync = time.Now()
		merged = slices.Clone(s.Users)
	}); uerr != nil {
		return nil, uerr
	}
	if err != nil {
		return res, err
	}
	// Konton som tagits bort ur katalogen spärras och loggas ut.
	for _, u := range merged {
		if u.Action != notInDirectory || u.ID == "" {
			continue
		}
		progress(0.9, "blocking "+u.UPN+", who is not in the directory")
		berr := c.Block(ctx, u.ID)
		_ = env.M365.Store.update(func(s *m365State) {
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

// mergeUsers lägger nya resultat över gamla, så att en användare som tagits
// bort ur katalogen fortfarande syns.
func mergeUsers(old, cur []m365.UserResult) []m365.UserResult {
	out := slices.Clone(cur)
	for _, o := range old {
		if !slices.ContainsFunc(cur, func(c m365.UserResult) bool { return c.UID == o.UID }) {
			if o.Action != m365.Blocked && o.Action != m365.Deleted {
				o.Action = notInDirectory
			}
			o.Error = ""
			out = append(out, o)
		}
	}
	return out
}

// m365Password ger ett startlösenord som uppfyller Microsofts krav (tre av
// fyra teckenklasser): små bokstäver, siffror och bindestreck.
func m365Password() string {
	for {
		p := useradmin.GeneratePassword()
		if strings.ContainsAny(p, "0123456789") {
			return p
		}
	}
}

// m365SyncTeams skapar ett team för hela företaget och ett per grupp i
// katalogen (utom administratörsgruppen).
func (env *Env) m365SyncTeams(ctx context.Context, progress func(float64, string)) ([]m365.TeamResult, error) {
	st := env.M365.Store.get()
	if !st.Enabled || st.AdminID == "" {
		return nil, errors.New("the Microsoft 365 option is not fully configured")
	}
	c, err := env.m365Client()
	if err != nil {
		return nil, err
	}
	dir, err := env.m365Directory()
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
		if u.ID != "" && u.Action != notInDirectory && u.Action != m365.Blocked && u.Action != m365.Deleted {
			ids[u.UID] = u.ID
			everyone = append(everyone, u.ID)
		}
	}
	company := st.Company
	if company == "" {
		company = "Alla"
	}
	teams := []m365.Team{{Name: company, MailNickname: "alla", Description: "Hela " + company, MemberIDs: everyone}}
	for _, g := range groups {
		if g.CN == adminGroup {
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
		progress(float64(i)/float64(len(teams)), "skapar teamet "+t.Name)
		r, err := c.EnsureTeam(ctx, t, func(msg string) { progress(float64(i)/float64(len(teams)), msg) })
		if err != nil {
			return out, err
		}
		out = append(out, *r)
		_ = env.M365.Store.update(func(s *m365State) {
			s.Teams = slices.DeleteFunc(s.Teams, func(x m365.TeamResult) bool { return x.GroupID == r.GroupID })
			s.Teams = append(s.Teams, *r)
		})
	}
	return out, nil
}

// m365API är GUI:ts API för M365-sidan.
func (env *Env) m365API() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/m365", func(w http.ResponseWriter, _ *http.Request) {
		s := env.M365.Store.get()
		type user struct {
			m365.UserResult
			Password string `json:"password,omitempty"`
		}
		users := make([]user, 0, len(s.Users))
		for _, u := range s.Users {
			pw := ""
			if !s.Passkey {
				pw = env.Secrets.value(m365PasswordPrefix + u.UID)
			}
			users = append(users, user{u, pw})
		}
		writeJSONResponse(w, http.StatusOK, struct {
			m365State
			Users []user `json:"users"`
		}{s, users})
	})
	mux.HandleFunc("POST /api/m365/synk", func(w http.ResponseWriter, _ *http.Request) {
		started := false
		err := env.M365.Store.update(func(s *m365State) {
			if s.Syncing || !s.Enabled || !s.Verified || s.AdminID == "" {
				return
			}
			s.Syncing, s.SyncError, s.SyncMessage, started = true, "", "starting", true
		})
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !started {
			writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "Microsoft 365 is not ready to sync, or a sync is already running"})
			return
		}
		go env.m365SyncAll()
		writeJSONResponse(w, http.StatusAccepted, map[string]bool{"started": true})
	})
	// Ett spärrat konto (borttaget ur katalogen) kan tas bort i tenanten.
	// Microsoft behåller det i 30 dagar.
	mux.HandleFunc("POST /api/m365/anvandare/{uid}/ta-bort", func(w http.ResponseWriter, r *http.Request) {
		uid := r.PathValue("uid")
		var id string
		for _, u := range env.M365.Store.get().Users {
			if u.UID == uid && u.Action == m365.Blocked {
				id = u.ID
			}
		}
		if id == "" {
			writeJSONResponse(w, http.StatusConflict, map[string]string{"error": "only blocked accounts that have been removed from the directory can be deleted"})
			return
		}
		c, err := env.m365Client()
		if err == nil {
			err = c.DeleteUser(r.Context(), id)
		}
		if err != nil {
			writeJSONResponse(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if err := env.M365.Store.update(func(s *m365State) {
			for i := range s.Users {
				if s.Users[i].UID == uid {
					s.Users[i].Action = m365.Deleted
				}
			}
		}); err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]bool{"deleted": true})
	})
	return mux
}

// m365SyncAll synkar användare och team i bakgrunden, startat från GUI:t.
func (env *Env) m365SyncAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	progress := func(_ float64, msg string) {
		_ = env.M365.Store.update(func(s *m365State) { s.SyncMessage = msg })
	}
	_, err := env.m365SyncUsers(ctx, progress)
	if err == nil {
		_, err = env.m365SyncTeams(ctx, progress)
	}
	_ = env.M365.Store.update(func(s *m365State) {
		s.Syncing, s.SyncMessage = false, ""
		if err != nil {
			s.SyncError = err.Error()
		}
	})
}

func writeJSONResponse(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
