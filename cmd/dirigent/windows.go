package main

// Fas 4: Windows-datorer (ADR 0008). Teknikern väljer Samba AD eller
// Entra ID, anger var Windows-mediet finns, och dirigenten startar Samba AD,
// klienthanteringen och nätverksinstallationen och installerar Windows-VM:ar.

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
	"github.com/clbi/emergencycompany/internal/klientapi"
	winmedia "github.com/clbi/emergencycompany/internal/media"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/dhcp"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/klient"
	"github.com/clbi/emergencycompany/internal/services/sambaad"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/windeploy"
	"github.com/clbi/emergencycompany/internal/winunattend"
)

// Val för Windows-anslutning.
const (
	joinSamba = "Samba AD"
	joinEntra = "Entra ID"
	// skipMedia betyder att inga Windows-datorer installeras nu.
	skipMedia = "hoppa över"
)

// Val för att låta värden ladda ned Windows 11 från Microsoft.
const (
	dlWindows11 = "Windows 11 (svenska, kräver licens)"
	dlEval      = "Windows 11 Enterprise Evaluation (engelska, 90 dagar)"
	dlOwn       = "Nej, jag anger ISO:n själv"
)

// sambaImageDefault är Samba-avbilden för sambaad och windeploy. Den kan
// skrivas över med Images["samba"].
const sambaImageDefault = "ghcr.io/clbi/emergencycompany/samba:latest"

// Hemligheter som styr andra steg (DNS, DHCP och katalogen) när Windows-
// stegen körts.
const (
	secretSambaActive = "windows.sambaad.aktiv"
	secretNetBoot     = "windows.natverksboot.aktiv"
)

// Sökvägar på värden som windeploy får inmonterade.
const (
	hostIPXEDir = "/usr/lib/ipxe"
	hostWimboot = "/usr/lib/emergencycompany/wimboot"
)

func windowsSteps(env *Env, fileServer bool) []plan.Step {
	return []plan.Step{
		{ID: "windows", Title: "Windows: anslutning", DependsOn: []string{"m365", "ldap"}, Run: env.windowsJoin},
		// Samba AD lägger sina lösenord i valvet.
		{ID: "sambaad", Title: "Windows: Samba AD", DependsOn: []string{"windows", "dns", "valv"}, Run: func(ctx context.Context, sc *plan.StepContext) error {
			return env.sambaStep(ctx, sc, !fileServer)
		}},
		{ID: "klienthantering", Title: "Windows: klienthantering", DependsOn: []string{"windows", "pki", "socd", "cccp", "vpn", "chatt"}, Run: env.klientStep},
		{ID: "windowsmedia", Title: "Windows: installationsmedium", DependsOn: []string{"windows"}, Run: env.mediaStep},
		{ID: "windeploy", Title: "Windows: nätverksinstallation", DependsOn: []string{"windowsmedia", "klienthantering", "sambaad", "dhcp", "valv"}, Run: env.windeployStep},
		{ID: "windowsvm", Title: "Windows: virtuella datorer", DependsOn: []string{"windeploy"}, Run: env.windowsVMStep},
	}
}

func (env *Env) sambaImage() string {
	if i := env.Images["samba"]; i != "" {
		return i
	}
	return sambaImageDefault
}

// windowsJoin frågar hur Windows-datorerna ska anslutas. Entra ID kräver
// Microsoft 365.
func (env *Env) windowsJoin(ctx context.Context, sc *plan.StepContext) error {
	m365, err := m365Enabled(ctx, sc)
	if err != nil {
		return err
	}
	if !m365 {
		if _, err := sc.Ask(ctx, plan.Question{ID: "windows.anslutning", Prompt: "Windows-datorerna ansluts till Samba AD.",
			Help:    "Utan Microsoft 365 finns ingen Entra ID att ansluta till, så dirigenten startar en egen Windows-domän (Samba AD) med användarna från katalogen.",
			Choices: []string{joinSamba}}); err != nil {
			return err
		}
	} else if _, err := sc.Ask(ctx, plan.Question{ID: "windows.anslutning", Prompt: "Hur ska Windows-datorerna anslutas?",
		Help: "Samba AD är en egen Windows-domän med användarna från katalogen; datorerna ansluts automatiskt vid installationen. " +
			"Entra ID är Microsofts molnkatalog; användaren loggar in med sitt jobbkonto första gången datorn startar.",
		Choices: []string{joinSamba, joinEntra}}); err != nil {
		return err
	}
	j, err := answer(ctx, sc, "windows.anslutning")
	if err != nil {
		return err
	}
	sc.Progress(1, "Windows-datorerna ansluts till "+j+".")
	return nil
}

func joinChoice(ctx context.Context, sc *plan.StepContext) (string, error) {
	return answer(ctx, sc, "windows.anslutning")
}

// realm är AD-domänen, en underdomän till företagets domän.
func (s *site) realm() string { return "ad." + s.Domain }

// netbiosName gör ett NetBIOS-namn (högst 15 tecken, A–Z och 0–9) av
// domänens första del.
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

// windowsForwardZones är DNS-zonerna som skickas till Samba AD.
func (env *Env) windowsForwardZones(s *site) []dns.ForwardZone {
	if env.Secrets.value(secretSambaActive) == "" {
		return nil
	}
	return []dns.ForwardZone{{Name: s.realm(), Servers: []string{net.JoinHostPort(s.svc("ad"), "53")}}}
}

// windowsNetBoot pekar PXE-klienter till nätverksinstallationen.
func (env *Env) windowsNetBoot(s *site) *dhcp.NetBoot {
	if env.Secrets.value(secretNetBoot) == "" {
		return nil
	}
	ip := s.svc("deploy")
	return &dhcp.NetBoot{Server: ip, IPXEScript: "http://" + ip + "/boot.ipxe"}
}

// sambaSyncCert är namnet (CN) på Samba AD:s klientcertifikat mot katalogen.
const sambaSyncCert = "sambaad.synk"

// ldapSyncClients är klientcertifikaten som får hämta lösenordssynken.
// Filservern hämtar bara NT-hashar (ADR 0013).
func (env *Env) ldapSyncClients() []string {
	if env.Secrets.value(secretSambaActive) == "" {
		return []string{"filserver"}
	}
	return []string{"filserver", sambaSyncCert}
}

// ldapListen ger katalogens adresser. Samba AD har 389 och 636 på sin egen
// adress på samma värd, så då lyssnar katalogen bara på värdens och
// routerns adresser och loopback i stället för på alla.
func (env *Env) ldapListen(s *site) (plain, tls string) {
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

// internalClientCert ger ett klientcertifikat från dirigentens CA, sparat
// bland hemligheterna, för tjänster som ska nå katalogens admin-API.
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
		sc.Progress(1, "Samba AD behövs inte, datorerna ansluts till Entra ID.")
		return nil
	}
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	adminPw, err := env.Secrets.get("sambaad.administrator", randomSecret)
	if err != nil {
		return err
	}
	joinPw, err := env.Secrets.get("sambaad.ec-join", randomSecret)
	if err != nil {
		return err
	}
	crt, key, err := env.internalClientCert(sambaSyncCert)
	if err != nil {
		return err
	}
	// Katalogen ska lämna ut NT-hashar till Samba AD, och DNS skicka
	// AD-zonen dit.
	if _, err := env.Secrets.set(secretSambaActive, "1"); err != nil {
		return err
	}
	sc.Progress(0.1, "startar om katalogen med lösenordssynk för Samba AD")
	if err := env.deployLDAP(ctx, sc, s); err != nil {
		return err
	}
	sc.Progress(0.2, "DNS skickar "+s.realm()+" till Samba AD")
	if err := env.dns(ctx, sc); err != nil {
		return err
	}
	ip := s.svc("ad")
	cfg := sambaad.Config{Realm: s.realm(), NetBIOS: netbiosName(s.Domain), IP: ip, DNSForwarder: s.Addr.Router.String(),
		Katalog: "https://" + net.JoinHostPort(s.HostIP, ldapAdminPort), FileServer: fileServer}
	sc.Progress(0.3, fmt.Sprintf("skapar Windows-domänen %s (%s) på %s", strings.ToUpper(cfg.Realm), cfg.NetBIOS, ip))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "sambaad", Image: env.sambaImage(), Service: "sambaad", HostNetwork: true, Data: true, Inbound: sambaADPorts,
		Capabilities: []string{"SYS_ADMIN"},
		Files: map[string]string{"config.json": mustJSON(cfg), "admin-password": adminPw, "join-password": joinPw,
			"tls.crt": crt, "tls.key": key, "ca.crt": string(pki.EncodeCert(env.Hosts.CA().Cert))},
	}); err != nil {
		return err
	}
	sc.Progress(0.6, "väntar på domänkontrollanten (första starten tar någon minut)")
	if err := waitFor(ctx, 5*time.Minute, func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "389"), 3*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err != nil {
		return withLog(ctx, s.Client, "sambaad", fmt.Errorf("domänkontrollanten svarar inte på %s: %w", ip, err))
	}
	now := time.Now().UTC()
	for _, e := range []struct{ path, title, user, pw, note string }{
		{"tjanster/samba-ad-administrator", "Samba AD: Administrator", "Administrator@" + strings.ToUpper(cfg.Realm), adminPw, "Domänens administratör. Använd helst ett eget konto i gruppen admins."},
		{"tjanster/samba-ad-ec-join", "Samba AD: anslutningskonto", "ec-join@" + strings.ToUpper(cfg.Realm), joinPw, "Får bara ansluta datorer till domänen."},
	} {
		if err := env.vaultPut(ctx, s, e.path, vault.Entry{Title: e.title, Username: e.user, Value: e.pw, Note: e.note, Updated: now, UpdatedBy: "dirigenten"}); err != nil {
			return err
		}
	}
	msg := fmt.Sprintf("Windows-domänen %s (%s) är igång på %s. Användare och grupper synkas från katalogen varje minut; medlemmar i admins blir domänadministratörer. Lösenord byts i katalogen, inte i Windows.",
		strings.ToUpper(cfg.Realm), cfg.NetBIOS, ip)
	if fileServer {
		msg += fmt.Sprintf(` Filservern har utdelningarna \\%s\gemensam och \\%s\hem.`, cfg.Realm, cfg.Realm)
	}
	sc.Progress(1, msg)
	return nil
}

func (env *Env) klientStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	caPEM, _, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.svc("klient")
	crt, key, err := env.companyCert(ctx, s, "klient", s.name("klient"), ip)
	if err != nil {
		return err
	}
	adminCrt, adminKey, err := env.internalClientCert("klient.pki")
	if err != nil {
		return err
	}
	token, err := env.Secrets.get("klient.token", randomSecret)
	if err != nil {
		return err
	}
	cccpToken, err := env.cccpToken()
	if err != nil {
		return err
	}
	url := "https://" + s.name("klient")
	cfg := klient.Config{URL: url, IP: ip, Token: token, PKI: "https://" + s.name("pki"),
		Socd:   &klientapi.Socd{Server: net.JoinHostPort(s.name("soc"), socdPort), ServerName: s.name("soc")},
		CCCP:   &klientapi.CCCP{Server: "https://" + s.name("cccp"), Token: cccpToken},
		Policy: klientapi.Policy{Updates: klientapi.UpdatePolicy{Automatic: true, Hour: 3}},
		// Alla datorer får en VPN-tunnel som alltid är uppe utanför kontoret (ADR 0018).
		VPN: &klient.VPNConfig{API: "https://" + net.JoinHostPort(s.name("vpn"), vpnComputersPort), Domain: s.Domain},
		// Alla datorer får chattprogrammet, inställt på företagets chatt.
		Chat: &klientapi.Chat{Name: chatName(s.Company), URL: "https://" + s.name("chatt")}}
	sc.Progress(0.3, "startar klienthanteringen på "+s.name("klient"))
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "klient", Service: "klient", HostNetwork: true, Data: true, Hosts: s.hosts("pki", "soc", "vpn"),
		Inbound: &agentapi.Inbound{Ports: agentapi.TCP(80, 443, 7444)},
		Files: map[string]string{"config.json": mustJSON(cfg), "tls.crt": crt, "tls.key": key,
			"foretags-ca.crt": string(caPEM), "admin-ca.crt": string(pki.EncodeCert(env.Hosts.CA().Cert)),
			"admin.crt": adminCrt, "admin.key": adminKey},
	}); err != nil {
		return err
	}
	// Svarsfilerna låser installationsskriptet med dess SHA-256.
	sc.Progress(0.7, "hämtar installationsskriptet")
	hc, err := env.companyClient(s)
	if err != nil {
		return err
	}
	var sum string
	if err := waitFor(ctx, time.Minute, func() error {
		resp, err := hc.Get(url + "/setup.ps1")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("setup.ps1: %s %v", resp.Status, err)
		}
		h := sha256.Sum256(b)
		sum = hex.EncodeToString(h[:])
		return nil
	}); err != nil {
		return withLog(ctx, s.Client, "klient", fmt.Errorf("klienthanteringen svarar inte: %w", err))
	}
	if _, err := env.Secrets.set("klient.setup.sha256", sum); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Klienthanteringen är igång på %s. Windows-datorerna installerar Windows Update automatiskt kl. 03 och skickar sina loggar till socd.", url))
	return nil
}

func (env *Env) mediaStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	dl, err := sc.Ask(ctx, plan.Question{ID: "windows.hamta", Prompt: "Ska värden ladda ned Windows 11 från Microsoft?",
		Help: "Värden laddar ned ISO:n (6–7 GB) själv, så den behöver internet. " +
			"Vanlig Windows 11 är på svenska och kräver en licens per dator för att aktiveras; länken hämtas från Microsofts nedladdningssida och det kan sluta fungera när Microsoft ändrar sidan. " +
			"Windows 11 Enterprise Evaluation finns inte på svenska (tangentbord och format blir ändå svenska), behöver ingen licens men slutar fungera efter 90 dagar: en nödlösning, inte för drift. " +
			"Välj \"" + dlOwn + "\" för att klistra in en länk eller ange en ISO på ett USB-minne.",
		Choices: []string{dlWindows11, dlEval, dlOwn}})
	if err != nil {
		return err
	}
	src, note := "", ""
	switch dl {
	case dlWindows11:
		src = winmedia.SourceWindows11
	case dlEval:
		src = winmedia.SourceWindows11Eval
	}
	if src != "" {
		st, err := prepareMedia(ctx, sc, s.Client, src, 0, 1)
		if err == nil {
			sc.Progress(1, mediaReady(s.Host, st))
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		// Reserven: teknikern anger ISO:n själv.
		note = "Nedladdningen från Microsoft misslyckades (" + err.Error() + "). "
		sc.Progress(0, note+"Ange ISO:n själv.")
	}
	src, err = sc.Ask(ctx, plan.Question{ID: "windows.media", Prompt: "Var finns Windows 11-mediet (ISO)?",
		Help: note + "Hämta Windows 11 som ISO från microsoft.com/software-download/windows11 och klistra in nedladdningslänken (den gäller ett dygn), " +
			"eller sätt in ett USB-minne med ISO:n i värden och ange sökvägen, till exempel /media/usb/Win11_24H2_Swedish_x64.iso. " +
			"Skriv \"" + skipMedia + "\" om inga Windows-datorer ska installeras nu.",
		Validate: func(v string) error {
			v = strings.TrimSpace(v)
			if v == skipMedia || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "/") {
				return nil
			}
			return errors.New("ange en https-länk, en sökväg som börjar med / eller \"" + skipMedia + "\"")
		}})
	if err != nil {
		return err
	}
	src = strings.TrimSpace(src)
	if src == skipMedia {
		sc.Progress(1, "Inga Windows-datorer installeras nu.")
		return nil
	}
	st, err := prepareMedia(ctx, sc, s.Client, src, 0, 1)
	if err != nil {
		return err
	}
	sc.Progress(1, mediaReady(s.Host, st))
	return nil
}

func mediaReady(host string, st agentapi.MediaStatus) string {
	msg := fmt.Sprintf("Windows-mediet är klart på %s (språk %s).", host, st.Language)
	if st.Source == winmedia.SourceWindows11Eval {
		msg += " Det är Windows 11 Enterprise Evaluation, som slutar fungera 90 dagar efter installationen. Byt till licensierad Windows innan dess."
	}
	return msg
}

// prepareMedia hämtar och packar upp Windows-mediet på en värd och väntar
// tills det är klart. Förloppet visas mellan from och to.
func prepareMedia(ctx context.Context, sc *plan.StepContext, c *agentapi.Client, src string, from, to float64) (agentapi.MediaStatus, error) {
	if st, err := c.Media(ctx, "windows"); err == nil && st.State == agentapi.MediaReady {
		return st, nil
	}
	if _, err := c.PrepareMedia(ctx, "windows", agentapi.MediaRequest{Source: src}); err != nil {
		return agentapi.MediaStatus{}, err
	}
	for {
		st, err := c.Media(ctx, "windows")
		if err != nil {
			return st, err
		}
		switch st.State {
		case agentapi.MediaReady:
			return st, nil
		case agentapi.MediaFailed:
			return st, fmt.Errorf("mediet kunde inte förberedas: %s", st.Detail)
		}
		sc.Progress(from+(to-from)*(0.05+0.9*st.Progress), st.Detail)
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// unattendBase är svarsfilens inställningar utom datornamnet.
func (env *Env) unattendBase(ctx context.Context, sc *plan.StepContext, s *site, media agentapi.MediaStatus) (winunattend.Options, error) {
	j, err := joinChoice(ctx, sc)
	if err != nil {
		return winunattend.Options{}, err
	}
	adminPw, err := env.Secrets.get("windows.administrator", randomSecret)
	if err != nil {
		return winunattend.Options{}, err
	}
	o := winunattend.Options{Organization: s.Company, UILanguage: media.Language, AdminPassword: adminPw,
		Evaluation: media.Source == winmedia.SourceWindows11Eval,
		SetupURL:   "http://" + s.svc("klient") + "/setup.ps1", SetupSHA256: env.Secrets.value("klient.setup.sha256")}
	if j == joinSamba {
		o.Join, o.Domain, o.JoinUser, o.JoinPassword = winunattend.SambaAD, s.realm(), sambaad.JoinAccount, env.Secrets.value("sambaad.ec-join")
	} else {
		o.Join = winunattend.Entra
	}
	if err := env.vaultPut(ctx, s, "tjanster/windows-administrator", vault.Entry{Title: "Windows: lokal administratör",
		Username: "Administrator", Value: adminPw, Note: "Den inbyggda administratören på alla Windows-datorer som dirigenten installerat.",
		Updated: time.Now().UTC(), UpdatedBy: "dirigenten"}); err != nil {
		return winunattend.Options{}, err
	}
	return o, nil
}

func (env *Env) windeployStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	media, err := s.Client.Media(ctx, "windows")
	if err != nil || media.State != agentapi.MediaReady {
		sc.Progress(1, "Inget Windows-medium, så nätverksinstallationen startas inte.")
		return nil
	}
	o, err := env.unattendBase(ctx, sc, s, media)
	if err != nil {
		return err
	}
	sharePw, err := env.Secrets.get("windeploy.installera", randomSecret)
	if err != nil {
		return err
	}
	ip := s.svc("deploy")
	cfg := windeploy.Config{IP: ip, Unattend: o}
	cfg.Unattend.AdminPassword, cfg.Unattend.JoinPassword = "", "" // ligger i egna filer
	sc.Progress(0.3, "startar nätverksinstallationen på "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "windeploy", Image: env.sambaImage(), Service: "windeploy", HostNetwork: true, Data: true,
		Inbound: &agentapi.Inbound{Ports: slices.Concat(agentapi.UDP(69), agentapi.TCP(80, 445))},
		Volumes: []agentapi.Volume{
			{Host: media.Dir, Container: "/media", ReadOnly: true},
			{Host: hostIPXEDir, Container: "/ipxe", ReadOnly: true},
			{Host: hostWimboot, Container: "/wimboot", ReadOnly: true},
		},
		Files: map[string]string{"config.json": mustJSON(cfg), "share-password": sharePw,
			"admin-password": o.AdminPassword, "join-password": o.JoinPassword},
	}); err != nil {
		return err
	}
	if _, err := env.Secrets.set(secretNetBoot, "1"); err != nil {
		return err
	}
	sc.Progress(0.7, "DHCP pekar datorer som startar från nätverket hit")
	if err := env.dhcp(ctx, sc); err != nil {
		return err
	}
	sc.Progress(1, fmt.Sprintf("Starta datorerna som ska få Windows från nätverket (PXE, ofta F12). Stäng av Secure Boot under installationen. "+
		"Allt på datorns disk raderas. Datorerna får namnen PC-0001, PC-0002 och så vidare, ansluts till %s och registreras i klienthanteringen. "+
		"Den lokala administratörens lösenord ligger i valvet.", map[bool]string{true: s.realm(), false: "Entra ID när användaren loggar in"}[o.Join == winunattend.SambaAD]))
	return nil
}

func (env *Env) windowsVMStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	media, err := s.Client.Media(ctx, "windows")
	if err != nil || media.State != agentapi.MediaReady {
		sc.Progress(1, "Inget Windows-medium, så inga Windows-VM:ar installeras.")
		return nil
	}
	// Med flera värdar väljer teknikern vilken som kör VM:arna.
	host, c, err := env.pickHost(ctx, sc, "windows.vmvard", "Vilken värd ska köra Windows-VM:arna?")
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
		sc.Progress(1, host+" kan inte köra VM:ar, så inga Windows-VM:ar installeras.")
		return nil
	}
	v, err := sc.Ask(ctx, plan.Question{ID: "windows.vmantal", Prompt: "Hur många Windows-datorer ska installeras som VM:ar på " + host + "?",
		Help: "Varje VM får 4 GB minne, 2 processorer och 64 GB disk. Ange 0 om alla datorer installeras via nätverket.", Default: "0",
		Validate: func(v string) error {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 || n > 20 {
				return errors.New("ange ett tal mellan 0 och 20")
			}
			return nil
		}})
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	if n == 0 {
		sc.Progress(1, "Inga Windows-VM:ar.")
		return nil
	}
	// Mediet finns på routervärden; en annan värd hämtar det själv.
	if host != s.Host {
		sc.Progress(0, "förbereder Windows-mediet på "+host)
		if media, err = prepareMedia(ctx, sc, c, media.Source, 0, 0.5); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
	}
	o, err := env.unattendBase(ctx, sc, s, media)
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
		sc.Progress(0.5+0.5*float64(i-1)/float64(n), "installerar "+o.ComputerName+" på "+host)
		if _, err := c.Apply(ctx, agentapi.Workload{Name: strings.ToLower(o.ComputerName), Kind: agentapi.VM,
			Windows: true, DiskGB: 64, MemoryMB: 4096, CPUs: 2, InstallISO: media.ISO,
			InstallFiles: map[string]string{"autounattend.xml": string(xml)}}); err != nil {
			return fmt.Errorf("%s: %w", o.ComputerName, err)
		}
		names = append(names, o.ComputerName)
	}
	sc.Progress(1, fmt.Sprintf("Windows installeras på %s. Det tar 20–40 minuter; datorerna syns i klienthanteringen när de är klara.", strings.Join(names, ", ")))
	return nil
}

// chatName är namnet på företagets chatt i chattprogrammet.
func chatName(company string) string {
	if c := strings.TrimSpace(company); c != "" {
		return c
	}
	return "Företagets chatt"
}

// sambaADPorts är portarna en domänkontrollant behöver (ADR 0016): DNS,
// Kerberos, LDAP (även CLDAP över UDP för att hitta domänkontrollanten),
// RPC med dynamiska portar, SMB för sysvol, globala katalogen och NetBIOS.
var sambaADPorts = &agentapi.Inbound{Ports: slices.Concat(
	agentapi.TCP(53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269),
	agentapi.UDP(53, 88, 137, 138, 389, 464),
	[]agentapi.InboundPort{{Protocol: "tcp", Port: 49152, To: 65535}},
)}
