// The command ec-export takes out what is needed to quickly rebuild a
// company from its existing, still healthy environment: users, groups and
// computers from Active Directory and Entra ID, DNS zones and DHCP ranges.
// The result is an export package that the conductor reads in.
//
// Without flags it is a guide in the web browser that also collects documents
// that are good to have in a crisis. The flags are for scheduled runs.
//
// Run it in advance, for example once a month, and keep the package
// offline. See docs/export.md.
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
	out         string
	encrypt     bool
	ad          bool
	adServer    string
	adUser      string
	adBase      string
	adTLS       string
	adInsec     bool
	adNoDNS     bool
	entra       bool
	tenant      string
	dhcpXML     string
	dhcpSrv     string
	axfr        multi
	company     string
	companyFile string
	showVers    bool
	overwrite   bool
	guide       bool
	noBrowser   bool
	previous    string

	// adPassword is the AD password from the guide; otherwise it is asked for.
	adPassword string
	// say shows progress.
	say func(format string, a ...any)
	// device is told the device code for Entra ID, besides say.
	device func(uri, code string)
}

func main() {
	o := options{say: say}
	flag.StringVar(&o.out, "out", "", "file to write the package to (default emergencycompany-export-YYYYMMDD.zip or .ecx)")
	flag.BoolVar(&o.encrypt, "encrypt", false, "encrypt the package with a passphrase (asked for, or EC_EXPORT_PASSPHRASE)")
	flag.BoolVar(&o.ad, "ad", false, "export from Active Directory")
	flag.StringVar(&o.adServer, "ad-server", "", "domain controller (default: looked up in DNS for the computer's domain)")
	flag.StringVar(&o.adUser, "ad-user", "", "account to sign in with, for example anna@corp.exempel.se (default on Windows: the signed-in user)")
	flag.StringVar(&o.adBase, "ad-base", "", "the domain's DN, for example DC=corp,DC=exempel,DC=se (default: from the domain controller)")
	flag.StringVar(&o.adTLS, "ad-tls", "ldaps", "ldaps (port 636), starttls or none (port 389, only with Windows sign-in)")
	flag.BoolVar(&o.adInsec, "ad-insecure-cert", false, "accept the domain controller's certificate without checking it")
	flag.BoolVar(&o.adNoDNS, "ad-no-dns", false, "skip AD-integrated DNS zones")
	flag.BoolVar(&o.entra, "entra", false, "export from Entra ID / Microsoft 365 (sign-in with a device code)")
	flag.StringVar(&o.tenant, "entra-tenant", "organizations", "the tenant's name, for example foretaget.onmicrosoft.com")
	flag.StringVar(&o.dhcpXML, "dhcp-xml", "", "file from PowerShell: Export-DhcpServer -File dhcp.xml")
	flag.StringVar(&o.dhcpSrv, "dhcp-server", "", "Windows DHCP server to export from (runs Export-DhcpServer, only on Windows)")
	flag.Var(&o.axfr, "dns-axfr", "zone@server to fetch with a zone transfer, can be given several times")
	flag.StringVar(&o.company, "company", "", "the company's name, if it cannot be read out")
	flag.StringVar(&o.companyFile, "company-file", "", "company.yaml to include, for example from an earlier environment's environment repo")
	flag.BoolVar(&o.overwrite, "overwrite", false, "overwrite the output file if it exists")
	flag.StringVar(&o.previous, "previous", "", "earlier package whose documents, and data that is not collected now, are brought along")
	collectOnce := flag.Bool("collect", false, "one run of the automatic collection that the guide has set up; the computer's scheduler uses it")
	flag.BoolVar(&o.guide, "guide", false, "start the guide in the web browser (the default without flags)")
	flag.BoolVar(&o.noBrowser, "no-browser", false, "with the guide: only show the address, don't open the browser")
	flag.BoolVar(&o.showVers, "version", false, "show the version")
	// The Swedish flag names from older versions still work.
	for old, cur := range map[string]string{"ut": "out", "krypterat": "encrypt", "ad-anvandare": "ad-user", "ad-bas": "ad-base",
		"ad-okontrollerat-cert": "ad-insecure-cert", "ad-utan-dns": "ad-no-dns", "foretag": "company", "foretaget": "company-file", "skriv-over": "overwrite"} {
		f := flag.Lookup(cur)
		flag.Var(f.Value, old, "same as -"+cur)
	}
	flag.Usage = func() {
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), `ec-export %s – exports what is needed to rebuild the company.

Without flags a guide opens in the web browser. It also collects documents
that are good to have in a crisis.

Examples:
  ec-export -ad -dhcp-server dhcp01 -encrypt          (on a domain-joined Windows computer)
  ec-export -entra -entra-tenant foretaget.onmicrosoft.com
  ec-export -ad -ad-server dc01.corp.exempel.se -ad-user anna@corp.exempel.se -entra
  ec-export -ad -encrypt -previous last-month.ecx     (keeps the documents from the guide)

Flags:
`, version.Version)
		flag.PrintDefaults()
	}
	flag.Parse()
	if o.showVers {
		fmt.Println(version.Version)
		return
	}
	if *collectOnce {
		if err := runCollect(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	start := run
	if o.guide || flag.NFlag() == 0 || (o.noBrowser && flag.NFlag() == 1) {
		start = runGuide
	}
	if err := start(context.Background(), o); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func say(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func run(ctx context.Context, o options) error {
	if !o.ad && !o.entra && o.dhcpXML == "" && o.dhcpSrv == "" && len(o.axfr) == 0 {
		flag.Usage()
		return errors.New("say what to export: -ad, -entra, -dhcp-xml, -dhcp-server or -dns-axfr, or run without flags for the guide")
	}
	ext := ".zip"
	if o.encrypt {
		ext = ".ecx"
	}
	if o.out == "" {
		o.out = "emergencycompany-export-" + time.Now().Format("20060102") + ext
	}
	if _, err := os.Stat(o.out); err == nil && !o.overwrite {
		return fmt.Errorf("%s already exists (use -overwrite)", o.out)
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
		if errors.Is(err, errConnect) {
			err = fmt.Errorf("%w (try -ad-tls starttls, or -ad-insecure-cert if the certificate comes from an internal CA)", err)
		}
		if err != nil {
			return fmt.Errorf("active directory: %w", err)
		}
		b.Merge(ab)
		say("  %d users, %d groups, %d computers, %d DNS zones", len(ab.Users), len(ab.Groups), len(ab.Computers), len(ab.DNS))
	}
	if o.entra {
		say("Entra ID:")
		eb, err := exportEntra(ctx, o)
		if err != nil {
			return fmt.Errorf("entra id: %w", err)
		}
		b.Merge(eb)
		say("  %d users, %d groups, %d devices, %d domains", len(eb.Users), len(eb.Groups), len(eb.Computers), len(eb.Domains))
	}
	if o.dhcpSrv != "" || o.dhcpXML != "" {
		say("DHCP:")
		scopes, src, err := exportDHCP(o)
		if err != nil {
			return fmt.Errorf("DHCP: %w", err)
		}
		b.DHCP = append(b.DHCP, scopes...)
		b.Manifest.Sources = append(b.Manifest.Sources, src)
		say("  %d ranges", len(scopes))
	}
	for _, spec := range o.axfr {
		zone, server, ok := strings.Cut(spec, "@")
		if !ok || zone == "" || server == "" {
			return fmt.Errorf("-dns-axfr should be zone@server, not %q", spec)
		}
		say("DNS: zone transfer of %s from %s", zone, server)
		z, err := network.AXFR(zone, server)
		if err != nil {
			return err
		}
		b.DNS = append(b.DNS, z)
		b.Manifest.Sources = append(b.Manifest.Sources, z.Source)
		say("  %d records", len(z.Records))
	}
	if o.previous != "" {
		prev, err := readPrevious(o.previous, pass)
		if err != nil {
			return fmt.Errorf("%s: %w", o.previous, err)
		}
		b.Update(prev)
		say("%d documents are brought along from %s", len(prev.Documents), o.previous)
	}
	if o.company != "" {
		b.Manifest.Suggestions.Company = o.company
	}
	if o.companyFile != "" {
		data, err := os.ReadFile(o.companyFile)
		if err != nil {
			return err
		}
		b.Company = string(data)
		b.Manifest.Sources = append(b.Manifest.Sources, "company.yaml")
		say("company.yaml is included (%d bytes)", len(data))
	}

	if err := save(o.out, b, pass, o.overwrite); err != nil {
		return err
	}
	abs, _ := filepath.Abs(o.out)
	say("")
	fmt.Print(export.Report(b))
	say("")
	say("The export package is saved in %s", abs)
	if !o.encrypt {
		say("It contains personal data and is not encrypted. Consider -encrypt.")
	}
	return nil
}

// save writes the package. The old file is kept until the new one is complete.
func save(file string, b *export.Bundle, pass string, overwrite bool) error {
	if b.Manifest.Suggestions.Subnet == "" {
		b.Manifest.Suggestions.Subnet = network.SuggestSubnet(b.DHCP)
	}
	if _, err := os.Stat(file); err == nil && !overwrite {
		return fmt.Errorf("%s: %w", file, os.ErrExist)
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".ec-export-*") // only the owner may read it
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := export.Write(f, b, pass); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// readPrevious reads an earlier package. A scheduled run uses the same
// passphrase for both; otherwise it is asked for.
func readPrevious(file, pass string) (*export.Bundle, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	b, err := export.Read(data, pass)
	if errors.Is(err, export.ErrPassphrase) && term.IsTerminal(int(os.Stdin.Fd())) {
		if pass, err = readSecret("Passphrase for the earlier package: ", "", ""); err != nil {
			return nil, err
		}
		b, err = export.Read(data, pass)
	}
	return b, err
}

func passphrase() (string, error) {
	for _, env := range []string{"EC_EXPORT_PASSPHRASE", "EC_EXPORT_LOSENFRAS"} {
		if p := os.Getenv(env); p != "" {
			return p, nil
		}
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("give the passphrase in EC_EXPORT_PASSPHRASE when ec-export does not run in a terminal")
	}
	fmt.Fprint(os.Stderr, "Passphrase for the package (at least 12 characters): ")
	a, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len([]rune(string(a))) < 12 {
		return "", errors.New("the passphrase must have at least 12 characters")
	}
	fmt.Fprint(os.Stderr, "The same passphrase again: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("the passphrases differ")
	}
	say("Keep the passphrase somewhere other than the package, for example in an envelope in the safe.")
	return string(a), nil
}

func readSecret(prompt, env, legacyEnv string) (string, error) {
	for _, e := range []string{env, legacyEnv} {
		if v := os.Getenv(e); e != "" && v != "" {
			return v, nil
		}
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("give the password in %s when ec-export does not run in a terminal", env)
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// adDomain guesses the computer's AD domain.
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
		return "", errors.New("give the domain controller with -ad-server")
	}
	_, srvs, err := net.LookupSRV("ldap", "tcp", "dc._msdcs."+domain)
	if err != nil || len(srvs) == 0 {
		return "", fmt.Errorf("found no domain controller for %s in DNS; give it with -ad-server", domain)
	}
	return strings.TrimSuffix(srvs[0].Target, "."), nil
}

var errConnect = errors.New("could not connect")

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
	tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: o.adInsec} //nolint:gosec // only when the technician asks for it
	var conn *ldap.Conn
	var err error
	switch o.adTLS {
	case "ldaps":
		conn, err = ldap.DialURL("ldaps://"+withPort(server, "636"), ldap.DialWithTLSConfig(tlsCfg))
	case "starttls", "none", "ingen": // ingen: older name for none
		conn, err = ldap.DialURL("ldap://" + withPort(server, "389"))
		if err == nil && o.adTLS == "starttls" {
			err = conn.StartTLS(tlsCfg)
		}
	default:
		return nil, fmt.Errorf("-ad-tls should be ldaps, starttls or none")
	}
	if err != nil {
		return nil, fmt.Errorf("%w to %s: %w", errConnect, server, err)
	}
	defer func() { _ = conn.Close() }()
	o.say("  connected to %s", server)

	if o.adUser == "" {
		if runtime.GOOS != "windows" {
			return nil, errors.New("give an account with -ad-user (signing in as the current user only works on Windows)")
		}
		if err := sspiBind(conn, host); err != nil {
			return nil, fmt.Errorf("sign in as the current Windows user: %w", err)
		}
	} else {
		if o.adTLS == "none" || o.adTLS == "ingen" {
			return nil, errors.New("passwords are not sent unencrypted; use -ad-tls ldaps or starttls")
		}
		pw := o.adPassword
		if pw == "" {
			if pw, err = readSecret("Password for "+o.adUser+": ", "EC_AD_PASSWORD", "EC_AD_LOSENORD"); err != nil {
				return nil, err
			}
		}
		if err := conn.Bind(o.adUser, pw); err != nil {
			return nil, fmt.Errorf("sign in as %s: %w", o.adUser, err)
		}
	}
	return ad.Export(conn, ad.Options{Base: o.adBase, SkipDNS: o.adNoDNS, Progress: func(s string) { o.say("  reading %s", s) }})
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
	o.say("  Go to %s and enter the code %s", dl.VerificationURI, dl.UserCode)
	if o.device != nil {
		o.device(dl.VerificationURI, dl.UserCode)
	}
	o.say("  Sign in with an account that may read the directory (global reader is enough).")
	tok, err := dl.Wait(ctx, nil)
	if err != nil {
		return nil, err
	}
	o.say("  signed in")
	c := &m365.Client{Token: m365.StaticToken(tok)}
	return entra.Export(ctx, c, func(s string) { o.say("  reading %s", s) })
}

func exportDHCP(o options) ([]export.DHCPScope, string, error) {
	file := o.dhcpXML
	src := "dhcp:" + filepath.Base(file)
	if o.dhcpSrv != "" {
		if runtime.GOOS != "windows" {
			return nil, "", errors.New("-dhcp-server only works on Windows; run Export-DhcpServer on the server and use -dhcp-xml")
		}
		dir, err := os.MkdirTemp("", "ec-export")
		if err != nil {
			return nil, "", err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		file = filepath.Join(dir, "dhcp.xml")
		o.say("  running Export-DhcpServer against %s", o.dhcpSrv)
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
