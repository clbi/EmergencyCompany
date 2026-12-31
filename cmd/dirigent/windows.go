package main

// Phase 4: Windows computers (ADR 0008). The technician chooses Samba AD or
// Entra ID, gives the location of the Windows media, and the conductor starts
// Samba AD, client management and the network installation and installs Windows VMs.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	winmedia "github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt"
	"github.com/clbi/emergencycompany/internal/services/dhcp"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/sambaad"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/windeploy"
	"github.com/clbi/emergencycompany/internal/ubuntuautoinstall"
	"github.com/clbi/emergencycompany/internal/winunattend"
)

// Choices for the Windows join.
const (
	joinSamba = "Samba AD"
	joinEntra = "Entra ID"
	// skipMedia as the answer to where the ISO is means no Windows computers
	// are installed now, like dlSkip.
	skipMedia = "skip"
)

// Choices for letting the host download Windows 11 from Microsoft.
const (
	dlWindows11 = "Windows 11 (English, needs a licence)"
	dlEval      = "Windows 11 Enterprise Evaluation (English, 90 days)"
	dlOwn       = "No, I will provide the ISO myself"
	dlSkip      = "Skip, no Windows computers are installed now"
)

// Choices for installing Ubuntu over the network (ADR 0048).
const (
	ubuntuDesktop = "Ubuntu 26.04 LTS Desktop (free)"
	ubuntuSkip    = "Skip, no Ubuntu computers are installed over the network"
)

// sambaImageDefault is the Samba image for sambaad and windeploy. It can be
// overridden with Images["samba"].
const sambaImageDefault = "ghcr.io/clbi/emergencycompany/samba:latest"

// Secrets that steer other steps (DNS, DHCP and the directory) once the
// Windows steps have run.
const (
	secretSambaActive = "windows.sambaad.aktiv"
	secretNetBoot     = "windows.natverksboot.aktiv"
	// secretSetupSHA256 is the checksum of client management's setup.ps1.
	secretSetupSHA256 = "klient.setup.sha256"
)

// Paths on the host that windeploy gets mounted.
const (
	hostIPXEDir = "/usr/lib/ipxe"
	hostWimboot = "/usr/lib/emergencycompany/wimboot"
)

func windowsSteps(env *Env, fileServer bool) []plan.Step {
	return []plan.Step{
		{ID: "windows", Title: "Windows: join", DependsOn: []string{"m365", "ldap"}, Run: env.windowsJoin},
		// Samba AD puts its passwords in the vault.
		{ID: "sambaad", Title: "Windows: Samba AD", DependsOn: []string{"windows", "dns", "vault"}, Run: func(ctx context.Context, sc *plan.StepContext) error {
			return env.sambaStep(ctx, sc, !fileServer)
		}},
		{ID: "clientmgmt", Title: "Windows: client management", DependsOn: []string{"windows", "pki", "socd", "cccp", "vpn", "chat"},
			Reads: []string{"clients"}, Run: env.clientMgmtStep},
		{ID: "windowsmedia", Title: "Windows: installation media", DependsOn: []string{"windows"}, Run: env.mediaStep},
		{ID: "ubuntumedia", Title: "Ubuntu: installation media", DependsOn: []string{"windows"}, Run: env.ubuntuMediaStep},
		{ID: "windeploy", Title: "Network installation of computers", DependsOn: []string{"windowsmedia", "ubuntumedia", "clientmgmt", "sambaad", "dhcp", "vault"},
			// 1: Ubuntu (ADR 0048). Where Windows was skipped the step was done without starting anything.
			// It follows the choice of systems, also when that is changed afterwards.
			Revision: 1, Follows: true, Run: env.windeployStep},
		{ID: "windowsvm", Title: "Windows: virtual computers", DependsOn: []string{"windeploy"}, Run: env.windowsVMStep},
	}
}

func (env *Env) sambaImage() string {
	if i := env.Images["samba"]; i != "" {
		return i
	}
	return sambaImageDefault
}

// windowsJoin asks how the Windows computers should be joined. Entra ID
// requires Microsoft 365.
func (env *Env) windowsJoin(ctx context.Context, sc *plan.StepContext) error {
	m365, err := m365tenant.Enabled(ctx, sc)
	if err != nil {
		return err
	}
	if !m365 {
		if _, err := sc.Ask(ctx, plan.Question{ID: conductor.QWindowsJoin, Prompt: "The Windows computers are joined to Samba AD.",
			Help:    "Without Microsoft 365 there is no Entra ID to join, so the conductor starts its own Windows domain (Samba AD) with the users from the directory.",
			Choices: []string{joinSamba}}); err != nil {
			return err
		}
	} else if _, err := sc.Ask(ctx, plan.Question{ID: conductor.QWindowsJoin, Prompt: "How should the Windows computers be joined?",
		Help: "Samba AD is a Windows domain of your own with the users from the directory; the computers are joined automatically during installation. " +
			"Entra ID is Microsoft's cloud directory; the user signs in with their work account the first time the computer starts.",
		Choices: []string{joinSamba, joinEntra}}); err != nil {
		return err
	}
	j, err := answer(ctx, sc, conductor.QWindowsJoin)
	if err != nil {
		return err
	}
	sc.Progress(1, "The Windows computers are joined to "+j+".")
	return nil
}

func joinChoice(ctx context.Context, sc *plan.StepContext) (string, error) {
	return answer(ctx, sc, conductor.QWindowsJoin)
}

// netbiosName makes a NetBIOS name (at most 15 characters, A–Z and 0–9) from
// the first part of the domain.
func netbiosName(domain string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.SplitN(domain, ".", 2)[0]) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	n := b.String()
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		n = "AD" + n
	}
	if len(n) > 15 {
		n = n[:15]
	}
	return n
}

// windowsForwardZones are the DNS zones forwarded to Samba AD.
func (env *Env) windowsForwardZones(s *conductor.Site) []dns.ForwardZone {
	if env.Secrets.value(secretSambaActive) == "" {
		return nil
	}
	return []dns.ForwardZone{{Name: s.Realm(), Servers: []string{net.JoinHostPort(s.Svc(conductor.SvcAD), "53")}}}
}

// windowsNetBoot points PXE clients to the network installation.
func (env *Env) windowsNetBoot(s *conductor.Site) *dhcp.NetBoot {
	if env.Secrets.value(secretNetBoot) == "" {
		return nil
	}
	ip := s.Svc(conductor.SvcDeploy)
	return &dhcp.NetBoot{Server: ip, IPXEScript: "http://" + ip + "/boot.ipxe"}
}

// sambaSyncCert is the name (CN) of Samba AD's client certificate towards the directory.
const sambaSyncCert = "sambaad.synk"

// ldapSyncClients are the client certificates that may fetch the password sync.
// The file server only fetches NT hashes (ADR 0013).
func (env *Env) ldapSyncClients() []string {
	if env.Secrets.value(secretSambaActive) == "" {
		return []string{"fileserver"}
	}
	return []string{"fileserver", sambaSyncCert}
}

// ldapListen gives the directory's addresses. Samba AD has 389 and 636 on its
// own address on the same host, so then the directory listens only on the
// host's and the router's addresses and loopback instead of on all.
func (env *Env) ldapListen(s *conductor.Site) (plain, tls string) {
	if env.Secrets.value(secretSambaActive) == "" {
		return "", ""
	}
	var p, t []string
	seen := map[string]bool{}
	for _, ip := range []string{"127.0.0.1", s.Addr.Router.String(), s.HostIP} {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			p, t = append(p, net.JoinHostPort(ip, "389")), append(t, net.JoinHostPort(ip, "636"))
		}
	}
	return strings.Join(p, ","), strings.Join(t, ",")
}

// internalClientCert gives a client certificate from the conductor's CA, saved
// among the secrets, for services that need the directory's admin API.
func (env *Env) internalClientCert(name string) (string, string, error) {
	if c, k := env.Secrets.value(name+".crt"), env.Secrets.value(name+".key"); c != "" && k != "" {
		return c, k, nil
	}
	c, err := env.Hosts.CA().IssueKeyPair(name, pki.Client, nil, 10*365*24*time.Hour)
	if err != nil {
		return "", "", err
	}
	k, err := pki.EncodeKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return "", "", err
	}
	return env.storePair(name, string(pki.EncodeCert(c.Leaf)), string(k))
}

func (env *Env) sambaStep(ctx context.Context, sc *plan.StepContext, fileServer bool) error {
	j, err := joinChoice(ctx, sc)
	if err != nil {
		return err
	}
	if j != joinSamba {
		sc.Progress(1, "Samba AD is not needed, the computers are joined to Entra ID.")
		return nil
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	adminPw, err := env.Secrets.get("sambaad.administrator", conductor.RandomSecret)
	if err != nil {
		return err
	}
	joinPw, err := env.Secrets.get("sambaad.ec-join", conductor.RandomSecret)
	if err != nil {
		return err
	}
	crt, key, err := env.internalClientCert(sambaSyncCert)
	if err != nil {
		return err
	}
	// The directory should hand out NT hashes to Samba AD, and DNS forward the
	// AD zone there.
	if _, err := env.Secrets.set(secretSambaActive, "1"); err != nil {
		return err
	}
	sc.Progress(0.1, "restarting the directory with password sync for Samba AD")
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(0.2, "DNS skickar "+s.Realm()+" to Samba AD")
	if err := env.dns(ctx, sc); err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcAD)
	cfg := sambaad.Config{Realm: s.Realm(), NetBIOS: netbiosName(s.Domain), IP: ip, DNSForwarder: s.Addr.Router.String(),
		Directory: "https://" + net.JoinHostPort(s.RouterIP, ldapAdminPort), FileServer: fileServer}
	sc.Progress(0.3, fmt.Sprintf("creating the Windows domain %s (%s) on %s", strings.ToUpper(cfg.Realm), cfg.NetBIOS, ip))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "sambaad", Image: env.sambaImage(), Service: "sambaad", HostNetwork: true, Data: true, Inbound: sambaADPorts,
		Capabilities: []string{"SYS_ADMIN"},
		Files:        conductor.WithTLS(map[string]string{"config.json": conductor.MustJSON(cfg), "admin-password": adminPw, "join-password": joinPw}, crt, key, env.hostsCAPEM()),
	}); err != nil {
		return err
	}
	sc.Progress(0.6, "waiting for the domain controller (the first start takes a minute or so)")
	if err := waitFor(ctx, 5*time.Minute, func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "389"), 3*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err != nil {
		return withLog(ctx, s.Client, "sambaad", fmt.Errorf("the domain controller is not responding on %s: %w", ip, err))
	}
	now := time.Now().UTC()
	for _, e := range []struct{ path, title, user, pw, note string }{
		{"tjanster/samba-ad-administrator", "Samba AD: Administrator", "Administrator@" + strings.ToUpper(cfg.Realm), adminPw, "The domain's administrator. Preferably use your own account in the group admins."},
		{"tjanster/samba-ad-ec-join", "Samba AD: join account", "ec-join@" + strings.ToUpper(cfg.Realm), joinPw, "May only join computers to the domain."},
	} {
		if err := env.vaultPut(ctx, s, e.path, vault.Entry{Title: e.title, Username: e.user, Value: e.pw, Note: e.note, Updated: now, UpdatedBy: "conductor"}); err != nil {
			return err
		}
	}
	msg := fmt.Sprintf("The Windows domain %s (%s) is running on %s. Users and groups are synced from the directory every minute; members of admins become domain administrators. Passwords are changed in the directory, not in Windows.",
		strings.ToUpper(cfg.Realm), cfg.NetBIOS, ip)
	if fileServer {
		msg += fmt.Sprintf(` The file server has the shares \\%s\gemensam and \\%s\hem.`, cfg.Realm, cfg.Realm)
	}
	sc.Progress(1, msg)
	return nil
}

func (env *Env) clientMgmtStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	policy, err := env.clientPolicy(ctx)
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcClients)
	adminCrt, adminKey, err := env.internalClientCert("klient.pki")
	if err != nil {
		return err
	}
	token, err := env.Secrets.get("klient.token", conductor.RandomSecret)
	if err != nil {
		return err
	}
	cccpToken, err := env.cccpCap().Token()
	if err != nil {
		return err
	}
	url := "https://" + s.Name(conductor.SvcClients)
	cfg := clientmgmt.Config{URL: url, IP: ip, Token: token, PKI: "https://" + s.Name(conductor.SvcPKI),
		Socd:   &clientapi.Socd{Server: net.JoinHostPort(s.Name(conductor.SvcSOC), socdPort), ServerName: s.Name(conductor.SvcSOC)},
		CCCP:   &clientapi.CCCP{Server: "https://" + s.Name(conductor.SvcCCCP), Token: cccpToken},
		Policy: policy,
		// All computers get a VPN tunnel that is always up outside the office (ADR 0018).
		VPN: &clientmgmt.VPNConfig{API: "https://" + net.JoinHostPort(s.Name(conductor.SvcVPN), vpnComputersPort), Domain: s.Domain},
		// The computers get a shortcut to the chat (ADR 0042).
		ChatURL: "https://" + s.Name(conductor.SvcChat)}
	sc.Progress(0.3, "starting client management on "+s.Name(conductor.SvcClients))
	if _, err := env.deployService(ctx, sc, s, conductor.Service{
		Name: conductor.SvcClients, What: "client management", CA: conductor.NoCA,
		Workload: agentapi.Workload{
			Name: "clientmgmt", Service: "clientmgmt", HostNetwork: true, Data: true, Hosts: s.Hosts(conductor.SvcPKI, conductor.SvcSOC, conductor.SvcVPN),
			Inbound: &agentapi.Inbound{Ports: agentapi.TCP(80, 443, 7444)},
			Files: map[string]string{"config.json": conductor.MustJSON(cfg), "foretags-ca.crt": string(caPEM), "admin-ca.crt": env.hostsCAPEM(),
				"admin.crt": adminCrt, "admin.key": adminKey},
		},
	}); err != nil {
		return err
	}
	// The answer files lock the installation script with its SHA-256.
	sc.Progress(0.7, "getting the install script")
	var sum string
	if err := waitFor(ctx, time.Minute, func() (err error) {
		sum, err = env.setupScriptSHA256(ctx, s)
		return err
	}); err != nil {
		return withLog(ctx, s.Client, "clientmgmt", fmt.Errorf("client management is not responding: %w", err))
	}
	if _, err := env.Secrets.set(secretSetupSHA256, sum); err != nil {
		return err
	}
	// The policy in config.json only applies the first time; after that the
	// file's policy is given to the running client management.
	sc.Progress(0.9, "giving client management the policy from company.yaml")
	if err := waitFor(ctx, time.Minute, func() error {
		return env.adminCall(ctx, http.MethodPut, clientAdmin, "/v1/policy", policy, nil)
	}); err != nil {
		return err
	}
	updates := "install updates when the users choose"
	if policy.Updates.Automatic {
		updates = fmt.Sprintf("install updates automatically at %02d:00", policy.Updates.Hour)
	}
	sc.Progress(1, fmt.Sprintf("Client management is running on %s. The computers %s, get %d programs and send their logs to socd.",
		url, updates, len(policy.Packages)+len(policy.Apps)+len(policy.UbuntuApps)))
	return nil
}

// setupScriptSHA256 is the checksum of client management's setup.ps1, which the
// answer files fetch.
func (env *Env) setupScriptSHA256(ctx context.Context, s *conductor.Site) (string, error) {
	hc, err := env.companyClient(s)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+s.Name(conductor.SvcClients)+"/setup.ps1", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("setup.ps1: %s %v", resp.Status, err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// defaultClientPolicy is client management's policy when company.yaml has none.
var defaultClientPolicy = clientapi.Policy{Updates: clientapi.UpdatePolicy{Automatic: true, Hour: 3}}

// clientPolicy is client management's policy from company.yaml (ADR 0022).
func (env *Env) clientPolicy(ctx context.Context) (clientapi.Policy, error) {
	f := env.desired(ctx)
	if f == nil || f.Clients == nil {
		return defaultClientPolicy, nil
	}
	c := f.Clients
	p := clientapi.Policy{CheckinMinutes: c.CheckinMinutes, Updates: clientapi.UpdatePolicy{Automatic: c.Updates.Automatic,
		Hour: c.Updates.Hour, DeferFeatureDays: c.Updates.DeferFeatureDays, DeferQualityDays: c.Updates.DeferQualityDays}}
	for _, r := range c.Registry {
		p.Registry = append(p.Registry, clientapi.RegistryValue{Key: r.Key, Name: r.Name, Type: r.Type, Value: r.Value})
	}
	for _, x := range c.Programs {
		p.Packages = append(p.Packages, clientapi.Package{Name: x.Name, Platform: x.Platform, URL: x.URL, SHA256: x.SHA256,
			Args: x.Args, DetectKey: x.DetectKey, DetectFile: x.DetectFile, Upgrade: x.Upgrade})
	}
	p.Apps, p.UbuntuApps = c.Apps, c.UbuntuApps
	if err := clientmgmt.Validate(p); err != nil {
		return p, fmt.Errorf("clients in %s: %w", company.FileName, err)
	}
	return p, nil
}

// noWindowsNow is what the media step says when the technician skipped it.
const noWindowsNow = "No Windows computers are installed now."

func (env *Env) mediaStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	dl, err := sc.Ask(ctx, plan.Question{ID: "windows.download", Prompt: "Should the host download Windows 11 from Microsoft?",
		Help: "The host downloads the ISO (6–7 GB) itself, so it needs internet. " +
			"Ordinary Windows 11 is in English (keyboard and formats become Swedish) and needs a licence per computer to activate; the link is fetched from Microsoft's download page, and that can stop working when Microsoft changes the page. " +
			"Windows 11 Enterprise Evaluation is also in English and needs no licence but stops working after 90 days: an emergency solution, not for production. " +
			"Choose \"" + dlOwn + "\" to paste a link or give an ISO on a USB stick, " +
			"or \"" + dlSkip + "\" to go on without Windows media.",
		Choices: []string{dlWindows11, dlEval, dlOwn, dlSkip}})
	if err != nil {
		return err
	}
	src, note := "", ""
	switch dl {
	case dlSkip:
		sc.Progress(1, noWindowsNow)
		return nil
	case dlWindows11:
		src = winmedia.SourceWindows11
	case dlEval:
		src = winmedia.SourceWindows11Eval
	}
	if src != "" {
		st, err := prepareMedia(ctx, sc, s.Client, "windows", src, 0, 1)
		if err == nil {
			sc.Progress(1, mediaReady(s.Host, st))
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		// The fallback: the technician provides the ISO.
		note = "The download from Microsoft failed (" + err.Error() + "). "
		sc.Progress(0, note+"Provide the ISO yourself.")
	}
	src, err = sc.Ask(ctx, plan.Question{ID: "windows.media", Prompt: "Where is the Windows 11 media (ISO)?",
		Help: note + "Download Windows 11 as an ISO from microsoft.com/software-download/windows11 and paste the download link (it is valid for a day), " +
			"or plug a USB stick with the ISO into the host and enter the path, for example /media/usb/Win11_24H2_EnglishInternational_x64.iso. " +
			"Enter \"" + skipMedia + "\" if no Windows computers are to be installed now.",
		Validate: func(v string) error {
			v = strings.TrimSpace(v)
			if v == skipMedia || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "/") {
				return nil
			}
			return errors.New("enter an https link, a path starting with / or \"" + skipMedia + "\"")
		}})
	if err != nil {
		return err
	}
	src = strings.TrimSpace(src)
	if src == skipMedia {
		sc.Progress(1, noWindowsNow)
		return nil
	}
	st, err := prepareMedia(ctx, sc, s.Client, "windows", src, 0, 1)
	if err != nil {
		return err
	}
	sc.Progress(1, mediaReady(s.Host, st))
	return nil
}

// ubuntuMediaStep asks whether Ubuntu is to be installed over the network and
// lets the host download it.
func (env *Env) ubuntuMediaStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	dl, err := sc.Ask(ctx, plan.Question{ID: conductor.QUbuntuDownload, Prompt: "Should Ubuntu be installed on computers over the network?",
		Help: "The host then downloads Ubuntu Desktop (6–7 GB) from ubuntu.com, so it needs internet. Ubuntu needs no licence and has LibreOffice. " +
			"The computers are installed without questions, like the Windows computers, and are connected to client management. " +
			"The users sign in to them with their name and password from the directory. " +
			"If both Windows and Ubuntu can be installed, a computer that boots from the network asks which one.",
		Choices: []string{ubuntuDesktop, ubuntuSkip}})
	if err != nil {
		return err
	}
	if dl != ubuntuDesktop {
		sc.Progress(1, "No Ubuntu computers are installed over the network.")
		return nil
	}
	if _, err := prepareMedia(ctx, sc, s.Client, "ubuntu", winmedia.SourceUbuntu, 0, 1); err != nil {
		return err
	}
	sc.Progress(1, "Ubuntu is ready on "+s.Host+".")
	return nil
}

func mediaReady(host string, st agentapi.MediaStatus) string {
	msg := fmt.Sprintf("The Windows media is ready on %s (language %s).", host, st.Language)
	if st.Source == winmedia.SourceWindows11Eval {
		msg += " It is Windows 11 Enterprise Evaluation, which stops working 90 days after installation. Switch to licensed Windows before then."
	}
	return msg
}

// prepareMedia downloads and unpacks the media name on a host and waits until
// it is ready. The progress is shown between from and to.
func prepareMedia(ctx context.Context, sc *plan.StepContext, c *agentapi.Client, name, src string, from, to float64) (agentapi.MediaStatus, error) {
	if st, err := c.Media(ctx, name); err == nil && st.State == agentapi.MediaReady {
		return st, nil
	}
	if _, err := c.PrepareMedia(ctx, name, agentapi.MediaRequest{Source: src}); err != nil {
		return agentapi.MediaStatus{}, err
	}
	for {
		st, err := c.Media(ctx, name)
		if err != nil {
			return st, err
		}
		switch st.State {
		case agentapi.MediaReady:
			return st, nil
		case agentapi.MediaFailed:
			return st, fmt.Errorf("the media could not be prepared: %s", st.Detail)
		}
		sc.Progress(from+(to-from)*(0.05+0.9*st.Progress), st.Detail)
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// unattendOptions is the answer file's settings except the computer name. join
// is joinSamba or joinEntra and setupSHA256 the checksum of setup.ps1.
func (env *Env) unattendOptions(s *conductor.Site, join string, media agentapi.MediaStatus, setupSHA256 string) (winunattend.Options, error) {
	adminPw, err := env.Secrets.get("windows.administrator", conductor.RandomSecret)
	if err != nil {
		return winunattend.Options{}, err
	}
	o := winunattend.Options{Organization: s.Company, UILanguage: media.Language, AdminPassword: adminPw,
		Evaluation: media.Source == winmedia.SourceWindows11Eval,
		SetupURL:   "http://" + s.Svc(conductor.SvcClients) + "/setup.ps1", SetupSHA256: setupSHA256}
	if join == joinSamba {
		o.Join, o.Domain, o.JoinUser, o.JoinPassword = winunattend.SambaAD, s.Realm(), sambaad.JoinAccount, env.Secrets.value("sambaad.ec-join")
	} else {
		o.Join = winunattend.Entra
	}
	return o, nil
}

// unattendBase is unattendOptions with the administrator's password also saved
// in the vault.
func (env *Env) unattendBase(ctx context.Context, s *conductor.Site, join string, media agentapi.MediaStatus, setupSHA256 string) (winunattend.Options, error) {
	o, err := env.unattendOptions(s, join, media, setupSHA256)
	if err != nil {
		return winunattend.Options{}, err
	}
	if err := env.vaultPut(ctx, s, "tjanster/windows-administrator", vault.Entry{Title: "Windows: local administrator",
		Username: "Administrator", Value: o.AdminPassword, Note: "The built-in administrator on all Windows computers the conductor has installed.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return winunattend.Options{}, err
	}
	return o, nil
}

// ubuntuOptions is the settings of Ubuntu's answer file except the computer
// name. The administrator's password is also saved in the vault.
func (env *Env) ubuntuOptions(ctx context.Context, s *conductor.Site) (ubuntuautoinstall.Options, error) {
	pw, err := env.Secrets.get("ubuntu.localadmin", conductor.RandomSecret)
	if err != nil {
		return ubuntuautoinstall.Options{}, err
	}
	ca, _, err := env.companyCA()
	if err != nil {
		return ubuntuautoinstall.Options{}, err
	}
	if err := env.vaultPut(ctx, s, "tjanster/ubuntu-localadmin", vault.Entry{Title: "Ubuntu: local administrator",
		Username: ubuntuautoinstall.AdminUser, Value: pw, Note: "The administrator on all Ubuntu computers installed over the network.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return ubuntuautoinstall.Options{}, err
	}
	return ubuntuautoinstall.Options{AdminPassword: pw, ClientsURL: "https://" + s.Name(conductor.SvcClients), CompanyCA: string(ca)}, nil
}

// deployMedia gives the media that the network installation can use. The
// answers are read so that the step is run again when they change.
func deployMedia(ctx context.Context, sc *plan.StepContext, c *agentapi.Client) (windows, ubuntu agentapi.MediaStatus, err error) {
	win, err := answer(ctx, sc, "windows.download")
	if err != nil {
		return windows, ubuntu, err
	}
	ubu, err := answer(ctx, sc, conductor.QUbuntuDownload)
	if err != nil {
		return windows, ubuntu, err
	}
	get := func(name string, wanted bool) agentapi.MediaStatus {
		if st, err := c.Media(ctx, name); wanted && err == nil && st.State == agentapi.MediaReady {
			return st
		}
		return agentapi.MediaStatus{}
	}
	return get("windows", win != dlSkip), get("ubuntu", ubu == ubuntuDesktop), nil
}

// windeployWorkload is the network installation with the media that exist.
func windeployWorkload(image, ip, sharePw string, windows, ubuntu agentapi.MediaStatus, w winunattend.Options, u ubuntuautoinstall.Options) agentapi.Workload {
	cfg := windeploy.Config{IP: ip, Unattend: w, Ubuntu: u}
	cfg.Unattend.AdminPassword, cfg.Unattend.JoinPassword = "", "" // kept in separate files
	files := map[string]string{"share-password": sharePw}
	volumes := []agentapi.Volume{{Host: hostIPXEDir, Container: "/ipxe", ReadOnly: true}}
	if windows.Dir != "" {
		cfg.MediaDir = "/media"
		files["admin-password"], files["join-password"] = w.AdminPassword, w.JoinPassword
		volumes = append(volumes, agentapi.Volume{Host: windows.Dir, Container: "/media", ReadOnly: true},
			agentapi.Volume{Host: hostWimboot, Container: "/wimboot", ReadOnly: true})
	}
	if ubuntu.Dir != "" {
		cfg.UbuntuDir = "/ubuntu"
		files["ubuntu-password"] = u.AdminPassword
		volumes = append(volumes, agentapi.Volume{Host: ubuntu.Dir, Container: "/ubuntu", ReadOnly: true})
	}
	files["config.json"] = conductor.MustJSON(cfg)
	return agentapi.Workload{Name: "windeploy", Image: image, Service: "windeploy", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.UDP(69), agentapi.TCP(80, 445))}, Volumes: volumes, Files: files}
}

func (env *Env) windeployStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	windows, ubuntu, err := deployMedia(ctx, sc, s.Client)
	if err != nil {
		return err
	}
	if windows.Dir == "" && ubuntu.Dir == "" {
		// If it was on before, computers must not be erased any more.
		if env.Secrets.value(secretNetBoot) != "" {
			if _, err := env.Secrets.set(secretNetBoot, ""); err != nil {
				return err
			}
			if err := env.dhcp(ctx, sc); err != nil {
				return err
			}
		}
		sc.Progress(1, "Neither Windows nor Ubuntu is to be installed, so the network installation does not start.")
		return nil
	}
	var w winunattend.Options
	var u ubuntuautoinstall.Options
	var done []string
	if windows.Dir != "" {
		j, err := joinChoice(ctx, sc)
		if err != nil {
			return err
		}
		if w, err = env.unattendBase(ctx, s, j, windows, env.Secrets.value(secretSetupSHA256)); err != nil {
			return err
		}
		done = append(done, fmt.Sprintf("Windows computers are joined to %s. ",
			map[bool]string{true: s.Realm(), false: "Entra ID when the user signs in"}[w.Join == winunattend.SambaAD]))
	}
	if ubuntu.Dir != "" {
		if u, err = env.ubuntuOptions(ctx, s); err != nil {
			return err
		}
		done = append(done, "On Ubuntu computers, sign in as "+ubuntuautoinstall.AdminUser+" and create an account for the user under Settings. ")
	}
	sharePw, err := env.Secrets.get("windeploy.installera", conductor.RandomSecret)
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcDeploy)
	sc.Progress(0.3, "starting the network installation on "+ip)
	if err := env.deployOnly(ctx, sc, s, windeployWorkload(env.sambaImage(), ip, sharePw, windows, ubuntu, w, u)); err != nil {
		return err
	}
	if _, err := env.Secrets.set(secretNetBoot, "1"); err != nil {
		return err
	}
	sc.Progress(0.7, "DHCP points computers that boot from the network here")
	if err := env.dhcp(ctx, sc); err != nil {
		return err
	}
	what := "Windows"
	if windows.Dir == "" {
		what = "Ubuntu"
	} else if ubuntu.Dir != "" {
		what = "Windows or Ubuntu"
		done = append(done, "Choose the system in the menu on the computer's screen; without a choice in two minutes it starts from its own disk. ")
	}
	sc.Progress(1, fmt.Sprintf("Boot the computers that are to get %s from the network (PXE, often F12). Turn off Secure Boot during the installation. "+
		"Everything on the computer's disk is erased. The computers get the names PC-0001, PC-0002 and so on and are registered in client management. %s"+
		"The local administrator's password is in the vault.", what, strings.Join(done, "")))
	return nil
}

func (env *Env) windowsVMStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	media, err := s.Client.Media(ctx, "windows")
	if err != nil || media.State != agentapi.MediaReady {
		sc.Progress(1, "No Windows media, so no Windows VMs are installed.")
		return nil
	}
	// With several hosts the technician chooses which one runs the VMs.
	host, c, err := env.pickHost(ctx, sc, "windows.vmHost", "Which host should run the Windows VMs?")
	if err != nil {
		return err
	}
	info, err := c.Info(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", host, err)
	}
	canVM := false
	for _, k := range info.Kinds {
		canVM = canVM || k == agentapi.VM
	}
	if !canVM {
		sc.Progress(1, host+" cannot run VMs, so no Windows VMs are installed.")
		return nil
	}
	v, err := sc.Ask(ctx, plan.Question{ID: "windows.vmCount", Prompt: "How many Windows computers should be installed as VMs on " + host + "?",
		Help: "Each VM gets 4 GB memory, 2 processors and 64 GB disk. Enter 0 if all computers are installed over the network.", Default: "0",
		Validate: func(v string) error {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 || n > 20 {
				return errors.New("enter a number between 0 and 20")
			}
			return nil
		}})
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	if n == 0 {
		sc.Progress(1, "No Windows VMs.")
		return nil
	}
	// The media is on the router host; another host fetches it itself.
	if host != s.Host {
		sc.Progress(0, "preparing the Windows media on "+host)
		if media, err = prepareMedia(ctx, sc, c, "windows", media.Source, 0, 0.5); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
	}
	j, err := joinChoice(ctx, sc)
	if err != nil {
		return err
	}
	o, err := env.unattendBase(ctx, s, j, media, env.Secrets.value(secretSetupSHA256))
	if err != nil {
		return err
	}
	var names []string
	for i := 1; i <= n; i++ {
		o.ComputerName = fmt.Sprintf("PC-VM%02d", i)
		xml, err := winunattend.Generate(o)
		if err != nil {
			return err
		}
		sc.Progress(0.5+0.5*float64(i-1)/float64(n), "installing "+o.ComputerName+" on "+host)
		if _, err := c.Apply(ctx, agentapi.Workload{Name: strings.ToLower(o.ComputerName), Kind: agentapi.VM,
			Windows: true, DiskGB: 64, MemoryMB: 4096, CPUs: 2, InstallISO: media.ISO,
			InstallFiles: map[string]string{"autounattend.xml": string(xml)}}); err != nil {
			return fmt.Errorf("%s: %w", o.ComputerName, err)
		}
		names = append(names, o.ComputerName)
	}
	sc.Progress(1, fmt.Sprintf("Windows is being installed on %s. It takes 20–40 minutes; the computers show up in client management when they are done.", strings.Join(names, ", ")))
	return nil
}

// sambaADPorts are the ports a domain controller needs (ADR 0016): DNS,
// Kerberos, LDAP (also CLDAP over UDP to find the domain controller),
// RPC with dynamic ports, SMB for sysvol, the global catalog and NetBIOS.
var sambaADPorts = &agentapi.Inbound{Ports: slices.Concat(
	agentapi.TCP(53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269),
	agentapi.UDP(53, 88, 137, 138, 389, 464),
	[]agentapi.InboundPort{{Protocol: "tcp", Port: 49152, To: 65535}},
)}
