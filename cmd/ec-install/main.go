// Command ec-install är installationsprogrammet som visas när en maskin startar
// från USB-minnet. Teknikern väljer roll (dirigent, värd eller båda), disk,
// värdnamn och nätverk, och installationen kopierar systemet till disken.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/installer"
	"github.com/clbi/emergencycompany/internal/release"
	"github.com/clbi/emergencycompany/internal/version"
)

const lockPath = "/run/ec-install.lock"

func main() {
	showVersion := flag.Bool("version", false, "skriv ut version och avsluta")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	ui := &ui{in: bufio.NewReader(os.Stdin), out: os.Stdout}
	for {
		err := ui.run(ctx)
		if err == nil || errors.Is(err, io.EOF) || ctx.Err() != nil {
			return
		}
		_, _ = fmt.Fprintf(ui.out, "\nFel: %v\n\nTryck Enter för att börja om.\n", err)
		if _, err := ui.in.ReadString('\n'); err != nil {
			return
		}
	}
}

type ui struct {
	in  *bufio.Reader
	out io.Writer
	// checked är sant när sökningen efter en nyare version är gjord, och
	// latest är den nyare versionen om teknikern valt att installera den.
	checked bool
	latest  *release.Manifest
	client  *release.Client
	label   string
}

func (u *ui) printf(format string, a ...any) { _, _ = fmt.Fprintf(u.out, format, a...) }

func (u *ui) ask(prompt, def string) (string, error) {
	if def != "" {
		u.printf("%s [%s]: ", prompt, def)
	} else {
		u.printf("%s: ", prompt)
	}
	line, err := u.in.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (u *ui) choose(prompt string, options []string) (int, error) {
	for {
		u.printf("\n%s\n", prompt)
		for i, o := range options {
			u.printf("  %d) %s\n", i+1, o)
		}
		s, err := u.ask("Välj", "")
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		u.printf("Ange en siffra mellan 1 och %d.\n", len(options))
	}
}

func (u *ui) run(ctx context.Context) error {
	u.printf("\033[2J\033[H")
	u.printf("==============================================\n")
	u.printf("  EmergencyCompany %s – installation\n", version.Version)
	u.printf("==============================================\n")

	if !u.checked {
		u.checkLatest(ctx)
		u.checked = true
	}

	boot, err := installer.BootDisk(ctx, "/sys")
	if err != nil {
		return err
	}
	disks, err := installer.ListDisks("/sys", boot)
	if err != nil {
		return err
	}
	if len(disks) == 0 {
		return errors.New("hittade ingen disk att installera på")
	}

	var cfg installer.Config
	r, err := u.choose("Vilken roll ska maskinen ha?", []string{
		"Dirigent – visar gränssnittet och bygger upp miljön",
		"Värd – kör företagets tjänster och virtuella maskiner",
		"Dirigent och värd på samma maskin – för en liten miljö med en enda server",
	})
	if err != nil {
		return err
	}
	cfg.Role = []installer.Role{installer.Dirigent, installer.Vard, installer.DirigentOchVard}[r]
	if cfg.Role == installer.DirigentOchVard {
		u.printf("\nMaskinen blir både dirigent och den första värden, alltså router. Den behöver två nätverkskort\n" +
			"(ett mot det nya nätet och ett mot internet). Fler värdar kan läggas till senare.\n")
	}

	labels := make([]string, len(disks))
	for i, d := range disks {
		labels[i] = d.String()
	}
	di, err := u.choose("Vilken disk ska systemet installeras på? ALLT PÅ DISKEN RADERAS.", labels)
	if err != nil {
		return err
	}
	disk := disks[di]
	if u.latest != nil && disk.SizeBytes < u.latest.Image.Size {
		u.printf("\nDisken är för liten för den nya versionen (%s). USB-minnets version installeras.\n", installer.HumanSize(u.latest.Image.Size))
		u.latest = nil
	}

	def := "dirigent"
	if cfg.Role.RunsHost() {
		def = "vard1"
	}
	for {
		cfg.Hostname, err = u.ask("\nVärdnamn", def)
		if err != nil {
			return err
		}
		if err := installer.ValidHostname(cfg.Hostname); err != nil {
			u.printf("%v\n", err)
			continue
		}
		break
	}

	if cfg.Network, err = u.network(cfg.Role); err != nil {
		return err
	}
	if cfg.Network.Interface, err = u.nic(); err != nil {
		return err
	}

	u.printf("\nSammanfattning\n")
	if u.latest != nil {
		u.printf("  Version:   %s (hämtas från internet)\n", u.latest.Version)
	} else {
		u.printf("  Version:   %s (från USB-minnet)\n", version.Version)
	}
	u.printf("  Roll:      %s\n", cfg.Role)
	u.printf("  Disk:      %s\n", disk)
	u.printf("  Värdnamn:  %s\n", cfg.Hostname)
	if cfg.Network.Interface != "" {
		u.printf("  Kort:      %s\n", cfg.Network.Interface)
	}
	if cfg.Network.DHCP {
		u.printf("  Nätverk:   DHCP\n")
	} else {
		u.printf("  Nätverk:   %s via %s\n", cfg.Network.Address, cfg.Network.Gateway)
	}
	confirm, err := u.ask(fmt.Sprintf("\nAllt på %s raderas. Skriv JA för att installera", disk.Dev()), "")
	if err != nil {
		return err
	}
	if confirm != "JA" {
		return errors.New("installationen avbröts")
	}

	unlock, err := lock()
	if err != nil {
		return err
	}
	defer unlock()

	in := &installer.Installer{
		SysRoot: "/sys",
		Run: func(ctx context.Context, name string, args ...string) error {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Progress: func(done, total int64) {
			pct := int(done * 100 / total)
			bar := strings.Repeat("#", pct/4) + strings.Repeat(".", 25-pct/4)
			u.printf("\r  %s [%s] %3d%%  %s av %s ", u.label, bar, pct, installer.HumanSize(done), installer.HumanSize(total))
		},
	}
	u.printf("\n")
	if u.latest != nil {
		u.label = "Hämtar"
		err := u.installLatest(ctx, in, boot, disk.Name, cfg)
		if errors.Is(err, installer.ErrSource) && ctx.Err() == nil {
			u.printf("\n\nHämtningen av den nya versionen misslyckades: %v\nUSB-minnets version installeras i stället.\n\n", err)
			u.latest = nil
		} else if err != nil {
			return err
		}
	}
	if u.latest == nil {
		u.label = "Kopierar"
		if err := in.Install(ctx, boot, disk.Name, cfg); err != nil {
			return err
		}
	}
	u.printf("\n\nInstallationen är klar.")
	if u.latest != nil {
		u.printf(" Maskinen har nu version %s.\nUSB-minnet har den äldre versionen %s; skriv gärna om det med den nya (se handboken).", u.latest.Version, version.Version)
	}
	u.printf("\nTa ut USB-minnet och tryck Enter för att starta om.\n")
	if _, err := u.in.ReadString('\n'); err != nil {
		return err
	}
	return exec.Command("systemctl", "reboot").Run()
}

// checkLatest söker efter en nyare signerad release på internet (ADR 0019).
// Utan internet, eller om något inte stämmer, installeras USB-minnets version.
func (u *ui) checkLatest(ctx context.Context) {
	if release.PublicKey == "" {
		u.printf("\nDen här imagen är byggd utan releasenyckel och söker inte efter nyare versioner.\n")
		return
	}
	u.client = &release.Client{HTTP: &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}}}
	u.printf("\nSöker efter en nyare version på internet ...\n")
	// Nätverket kan behöva några sekunder på sig att få en adress via DHCP.
	deadline := time.Now().Add(30 * time.Second)
	var m *release.Manifest
	var err error
	for {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		m, err = u.client.Latest(cctx)
		cancel()
		if err == nil || errors.Is(err, release.ErrSignature) || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	switch {
	case errors.Is(err, release.ErrSignature):
		u.printf("VARNING: versionsfilen på internet är inte signerad med projektets nyckel. USB-minnets version %s installeras.\n", version.Version)
		return
	case err != nil:
		u.printf("Ingen kontakt med releasesidan (%v).\nUSB-minnets version %s installeras.\n", err, version.Version)
		return
	case !m.HasImage() || !release.Newer(m.Version, version.Version):
		u.printf("USB-minnet har den senaste versionen (%s).\n", version.Version)
		return
	}
	u.printf("\nEn nyare version finns: %s, byggd %s. USB-minnet har %s.\n",
		m.Version, m.Built.Local().Format("2006-01-02"), version.Version)
	a, err := u.ask(fmt.Sprintf("Installera den nya versionen? Den hämtas under installationen (%s). Svara J eller N", installer.HumanSize(m.Image.Size)), "J")
	if err != nil {
		return
	}
	if strings.EqualFold(a, "n") || strings.EqualFold(a, "nej") {
		u.printf("USB-minnets version %s installeras.\n", version.Version)
		return
	}
	u.latest = m
}

// installLatest hämtar den nya versionen och skriver den direkt till disken.
// Varje del och hela imagen kontrolleras mot den signerade versionsfilen;
// ett fel ger installer.ErrSource, och då installeras USB-minnet i stället.
func (u *ui) installLatest(ctx context.Context, in *installer.Installer, boot, target string, cfg installer.Config) error {
	img, err := u.client.OpenImage(ctx, u.latest)
	if err != nil {
		return fmt.Errorf("%w: %w", installer.ErrSource, err)
	}
	defer func() { _ = img.Close() }()
	return in.InstallFrom(ctx, installer.Source{R: img, Size: img.Size(), Name: "version " + u.latest.Version}, boot, target, cfg)
}

// nic frågar vilket kort som går till företagets nät, om det finns flera.
// Övriga kort får DHCP, till exempel ett kort mot internet.
func (u *ui) nic() (string, error) {
	nics, err := installer.ListNICs("/sys")
	if err != nil || len(nics) < 2 {
		return "", nil //nolint:nilerr // ett eller inga kort: matcha alla som förut
	}
	labels := make([]string, len(nics))
	for i, n := range nics {
		labels[i] = n.String()
	}
	i, err := u.choose("Vilket nätverkskort går till företagets nya nät (LAN)? Övriga kort får adress via DHCP, till exempel ett kort mot internet.", labels)
	if err != nil {
		return "", err
	}
	return nics[i].Name, nil
}

func (u *ui) network(role installer.Role) (installer.Network, error) {
	var n installer.Network
	c, err := u.choose("Hur ska maskinen få sin IP-adress?", []string{
		"Statisk adress (rekommenderas, nätet har ännu ingen DHCP)",
		"DHCP",
	})
	if err != nil {
		return n, err
	}
	if c == 1 {
		n.DHCP = true
		return n, nil
	}
	if role == installer.DirigentOchVard {
		u.printf("\nFörslaget följer handboken: maskinen får .2 i 10.20.0.0/24. Routern får .1 och tjänsterna .10–.19.\n" +
			"Samma nät ska väljas i planen.\n")
	} else {
		u.printf("\nFörslaget följer handboken: värden .2 och dirigenten .3 i 10.20.0.0/24. Routern får .1 och tjänsterna .10–.19.\n" +
			"Dirigent och värd måste ligga i samma nät, och samma nät ska väljas i planen.\n")
	}
	for {
		s, err := u.ask("Adress med prefix", installer.SuggestedAddress(role).String())
		if err != nil {
			return n, err
		}
		if n.Address, err = netip.ParsePrefix(s); err == nil {
			break
		}
		u.printf("Ogiltig adress.\n")
	}
	gw := installer.SuggestedGateway(role, n.Address)
	def, hint := "", "lämna tomt om ingen"
	if gw.IsValid() {
		def, hint = gw.String(), "routerns adress; skriv - för ingen"
	}
	for {
		s, err := u.ask("Gateway ("+hint+")", def)
		if err != nil {
			return n, err
		}
		if s == "" || s == "-" {
			break
		}
		if n.Gateway, err = netip.ParseAddr(s); err == nil {
			break
		}
		u.printf("Ogiltig adress.\n")
	}
	def = ""
	if n.Gateway.IsValid() {
		def = n.Gateway.String()
	}
	s, err := u.ask("DNS-server ("+hint+")", def)
	if err != nil {
		return n, err
	}
	if a, err := netip.ParseAddr(s); err == nil {
		n.DNS = []netip.Addr{a}
	}
	return n, nil
}

// lock ser till att bara en konsol installerar åt gången.
func lock() (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("en installation pågår redan på en annan skärm")
	}
	return func() { _ = f.Close() }, nil
}
