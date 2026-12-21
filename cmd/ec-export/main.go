// Kommandot ec-export tar ut det som behövs för att snabbt bygga upp ett
// företag igen ur dess befintliga, ännu friska miljö: användare, grupper och
// datorer ur Active Directory och Entra ID, DNS-zoner och DHCP-intervall.
// Resultatet är ett exportpaket som dirigenten läser in.
//
// Kör det i förväg, till exempel en gång i månaden, och förvara paketet
// offline. Se docs/export.md.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/term"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/export/ad"
	"github.com/clbi/emergencycompany/internal/export/entra"
	"github.com/clbi/emergencycompany/internal/export/network"
	"github.com/clbi/emergencycompany/internal/m365"
	"github.com/clbi/emergencycompany/internal/version"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type options struct {
	out       string
	encrypt   bool
	ad        bool
	adServer  string
	adUser    string
	adBase    string
	adTLS     string
	adInsec   bool
	adNoDNS   bool
	entra     bool
	tenant    string
	dhcpXML   string
	dhcpSrv   string
	axfr      multi
	company   string
	foretaget string
	showVers  bool
	overwrite bool
}

func main() {
	var o options
	flag.StringVar(&o.out, "ut", "", "fil att skriva paketet till (standard emergencycompany-export-ÅÅÅÅMMDD.zip eller .ecx)")
	flag.BoolVar(&o.encrypt, "krypterat", false, "kryptera paketet med en lösenfras (frågas efter, eller EC_EXPORT_LOSENFRAS)")
	flag.BoolVar(&o.ad, "ad", false, "exportera ur Active Directory")
	flag.StringVar(&o.adServer, "ad-server", "", "domänkontrollant (standard: slås upp i DNS för datorns domän)")
	flag.StringVar(&o.adUser, "ad-anvandare", "", "konto att logga in med, till exempel anna@corp.exempel.se (standard på Windows: inloggad användare)")
	flag.StringVar(&o.adBase, "ad-bas", "", "domänens DN, till exempel DC=corp,DC=exempel,DC=se (standard: från domänkontrollanten)")
	flag.StringVar(&o.adTLS, "ad-tls", "ldaps", "ldaps (port 636), starttls eller ingen (port 389, bara med Windows-inloggning)")
	flag.BoolVar(&o.adInsec, "ad-okontrollerat-cert", false, "godta domänkontrollantens certifikat utan kontroll")
	flag.BoolVar(&o.adNoDNS, "ad-utan-dns", false, "hoppa över AD-integrerade DNS-zoner")
	flag.BoolVar(&o.entra, "entra", false, "exportera ur Entra ID / Microsoft 365 (inloggning med enhetskod)")
	flag.StringVar(&o.tenant, "entra-tenant", "organizations", "tenantens namn, till exempel foretaget.onmicrosoft.com")
	flag.StringVar(&o.dhcpXML, "dhcp-xml", "", "fil från PowerShell: Export-DhcpServer -File dhcp.xml")
	flag.StringVar(&o.dhcpSrv, "dhcp-server", "", "Windows DHCP-server att exportera från (kör Export-DhcpServer, bara på Windows)")
	flag.Var(&o.axfr, "dns-axfr", "zon@server att hämta med zonöverföring, kan anges flera gånger")
	flag.StringVar(&o.company, "foretag", "", "företagets namn, om det inte går att läsa ut")
	flag.StringVar(&o.foretaget, "foretaget", "", "foretaget.yaml att ta med, till exempel ur en tidigare miljös miljörepo")
	flag.BoolVar(&o.overwrite, "skriv-over", false, "skriv över utfilen om den finns")
	flag.BoolVar(&o.showVers, "version", false, "visa versionen")
	flag.Usage = func() {
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), `ec-export %s – tar ut det som behövs för att bygga upp företaget igen.

Exempel:
  ec-export -ad -dhcp-server dhcp01 -krypterat          (på en domänansluten Windows-dator)
  ec-export -entra -entra-tenant foretaget.onmicrosoft.com
  ec-export -ad -ad-server dc01.corp.exempel.se -ad-anvandare anna@corp.exempel.se -entra

Flaggor:
`, version.Version)
		flag.PrintDefaults()
	}
	flag.Parse()
	if o.showVers {
		fmt.Println(version.Version)
		return
	}
	if err := run(context.Background(), o); err != nil {
		fmt.Fprintln(os.Stderr, "fel:", err)
		os.Exit(1)
	}
}

func say(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func run(ctx context.Context, o options) error {
	if !o.ad && !o.entra && o.dhcpXML == "" && o.dhcpSrv == "" && len(o.axfr) == 0 {
		flag.Usage()
		return errors.New("ange vad som ska exporteras: -ad, -entra, -dhcp-xml, -dhcp-server eller -dns-axfr")
	}
	ext := ".zip"
	if o.encrypt {
		ext = ".ecx"
	}
	if o.out == "" {
		o.out = "emergencycompany-export-" + time.Now().Format("20060102") + ext
	}
	if _, err := os.Stat(o.out); err == nil && !o.overwrite {
		return fmt.Errorf("%s finns redan (använd -skriv-over)", o.out)
	}
	var pass string
	if o.encrypt {
		var err error
		if pass, err = passphrase(); err != nil {
			return err
		}
	}

	b := export.New(version.Version)
	if o.ad {
		say("Active Directory:")
		ab, err := exportAD(o)
		if err != nil {
			return fmt.Errorf("active directory: %w", err)
		}
		b.Merge(ab)
		say("  %d användare, %d grupper, %d datorer, %d DNS-zoner", len(ab.Users), len(ab.Groups), len(ab.Computers), len(ab.DNS))
	}
	if o.entra {
		say("Entra ID:")
		eb, err := exportEntra(ctx, o)
		if err != nil {
			return fmt.Errorf("entra id: %w", err)
		}
		b.Merge(eb)
		say("  %d användare, %d grupper, %d enheter, %d domäner", len(eb.Users), len(eb.Groups), len(eb.Computers), len(eb.Domains))
	}
	if o.dhcpSrv != "" || o.dhcpXML != "" {
		say("DHCP:")
		scopes, src, err := exportDHCP(o)
		if err != nil {
			return fmt.Errorf("DHCP: %w", err)
		}
		b.DHCP = append(b.DHCP, scopes...)
		b.Manifest.Sources = append(b.Manifest.Sources, src)
		say("  %d intervall", len(scopes))
	}
	for _, spec := range o.axfr {
		zone, server, ok := strings.Cut(spec, "@")
		if !ok || zone == "" || server == "" {
			return fmt.Errorf("-dns-axfr ska vara zon@server, inte %q", spec)
		}
		say("DNS: zonöverföring av %s från %s", zone, server)
		z, err := network.AXFR(zone, server)
		if err != nil {
			return err
		}
		b.DNS = append(b.DNS, z)
		b.Manifest.Sources = append(b.Manifest.Sources, z.Source)
		say("  %d poster", len(z.Records))
	}
	if b.Manifest.Suggestions.Subnet == "" {
		b.Manifest.Suggestions.Subnet = network.SuggestSubnet(b.DHCP)
	}
	if o.company != "" {
		b.Manifest.Suggestions.Company = o.company
	}
	if o.foretaget != "" {
		data, err := os.ReadFile(o.foretaget)
		if err != nil {
			return err
		}
		b.Foretaget = string(data)
		b.Manifest.Sources = append(b.Manifest.Sources, "foretaget.yaml")
		say("foretaget.yaml tas med (%d byte)", len(data))
	}

	f, err := os.OpenFile(o.out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := export.Write(f, b, pass); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	abs, _ := filepath.Abs(o.out)
	say("")
	fmt.Print(export.Report(b))
	say("")
	say("Exportpaketet är sparat i %s", abs)
	if !o.encrypt {
		say("Det innehåller personuppgifter och är inte krypterat. Överväg -krypterat.")
	}
	return nil
}

func passphrase() (string, error) {
	if p := os.Getenv("EC_EXPORT_LOSENFRAS"); p != "" {
		return p, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("ange lösenfrasen i EC_EXPORT_LOSENFRAS när ec-export inte körs i en terminal")
	}
	fmt.Fprint(os.Stderr, "Lösenfras för paketet (minst 12 tecken): ")
	a, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len([]rune(string(a))) < 12 {
		return "", errors.New("lösenfrasen ska ha minst 12 tecken")
	}
	fmt.Fprint(os.Stderr, "Samma lösenfras igen: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("lösenfraserna är olika")
	}
	say("Spara lösenfrasen på ett annat ställe än paketet, till exempel i ett kuvert i kassaskåpet.")
	return string(a), nil
}

func readSecret(prompt, env string) (string, error) {
	if v := os.Getenv(env); v != "" {
		return v, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("ange lösenordet i %s när ec-export inte körs i en terminal", env)
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// adDomain gissar datorns AD-domän.
func adDomain(user string) string {
	if _, d, ok := strings.Cut(user, "@"); ok {
		return d
	}
	if d := os.Getenv("USERDNSDOMAIN"); d != "" {
		return strings.ToLower(d)
	}
	return ""
}

func findDC(domain string) (string, error) {
	if domain == "" {
		return "", errors.New("ange domänkontrollanten med -ad-server")
	}
	_, srvs, err := net.LookupSRV("ldap", "tcp", "dc._msdcs."+domain)
	if err != nil || len(srvs) == 0 {
		return "", fmt.Errorf("hittar ingen domänkontrollant för %s i DNS; ange den med -ad-server", domain)
	}
	return strings.TrimSuffix(srvs[0].Target, "."), nil
}

func exportAD(o options) (*export.Bundle, error) {
	server := o.adServer
	if server == "" {
		var err error
		if server, err = findDC(adDomain(o.adUser)); err != nil {
			return nil, err
		}
	}
	host := server
	if h, _, err := net.SplitHostPort(server); err == nil {
		host = h
	}
	tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: o.adInsec} //nolint:gosec // bara när teknikern ber om det
	var conn *ldap.Conn
	var err error
	switch o.adTLS {
	case "ldaps":
		conn, err = ldap.DialURL("ldaps://"+withPort(server, "636"), ldap.DialWithTLSConfig(tlsCfg))
	case "starttls", "ingen":
		conn, err = ldap.DialURL("ldap://" + withPort(server, "389"))
		if err == nil && o.adTLS == "starttls" {
			err = conn.StartTLS(tlsCfg)
		}
	default:
		return nil, fmt.Errorf("-ad-tls ska vara ldaps, starttls eller ingen")
	}
	if err != nil {
		return nil, fmt.Errorf("anslut till %s: %w (prova -ad-tls starttls, eller -ad-okontrollerat-cert om certifikatet kommer från en intern CA)", server, err)
	}
	defer func() { _ = conn.Close() }()
	say("  ansluten till %s", server)

	if o.adUser == "" {
		if runtime.GOOS != "windows" {
			return nil, errors.New("ange ett konto med -ad-anvandare (inloggning som aktuell användare fungerar bara på Windows)")
		}
		if err := sspiBind(conn, host); err != nil {
			return nil, fmt.Errorf("logga in som aktuell Windows-användare: %w", err)
		}
	} else {
		if o.adTLS == "ingen" {
			return nil, errors.New("lösenord skickas inte okrypterat; använd -ad-tls ldaps eller starttls")
		}
		pw, err := readSecret("Lösenord för "+o.adUser+": ", "EC_AD_LOSENORD")
		if err != nil {
			return nil, err
		}
		if err := conn.Bind(o.adUser, pw); err != nil {
			return nil, fmt.Errorf("logga in som %s: %w", o.adUser, err)
		}
	}
	return ad.Export(conn, ad.Options{Base: o.adBase, SkipDNS: o.adNoDNS, Progress: func(s string) { say("  läser %s", s) }})
}

func withPort(server, port string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, port)
}

func exportEntra(ctx context.Context, o options) (*export.Bundle, error) {
	dl, err := m365.StartDeviceLogin(ctx, nil, m365.LoginURL, o.tenant, m365.PowerShellClientID, entra.Scopes)
	if err != nil {
		return nil, err
	}
	say("  Gå till %s och skriv in koden %s", dl.VerificationURI, dl.UserCode)
	say("  Logga in med ett konto som får läsa katalogen (global läsare räcker).")
	tok, err := dl.Wait(ctx, nil)
	if err != nil {
		return nil, err
	}
	say("  inloggad")
	c := &m365.Client{Token: m365.StaticToken(tok)}
	return entra.Export(ctx, c, func(s string) { say("  läser %s", s) })
}

func exportDHCP(o options) ([]export.DHCPScope, string, error) {
	file := o.dhcpXML
	src := "dhcp:" + filepath.Base(file)
	if o.dhcpSrv != "" {
		if runtime.GOOS != "windows" {
			return nil, "", errors.New("-dhcp-server fungerar bara på Windows; kör Export-DhcpServer på servern och använd -dhcp-xml")
		}
		dir, err := os.MkdirTemp("", "ec-export")
		if err != nil {
			return nil, "", err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		file = filepath.Join(dir, "dhcp.xml")
		say("  kör Export-DhcpServer mot %s", o.dhcpSrv)
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"Export-DhcpServer -ComputerName $env:EC_DHCP_SERVER -File $env:EC_DHCP_FILE -Force")
		cmd.Env = append(os.Environ(), "EC_DHCP_SERVER="+o.dhcpSrv, "EC_DHCP_FILE="+file)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, "", fmt.Errorf("Export-DhcpServer: %w: %s", err, firstLines(string(out)))
		}
		src = "dhcp:" + o.dhcpSrv
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	scopes, err := network.ParseWindowsDHCP(bufio.NewReader(f))
	return scopes, src, err
}

func firstLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 5 {
		lines = lines[:5]
	}
	return strings.Join(lines, " ")
}
