// Command ec-install är installationsprogrammet som visas när en maskin startar
// från USB-minnet. Teknikern väljer roll (dirigent eller värd), disk,
// värdnamn och nätverk, och installationen kopierar systemet till disken.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/clbi/emergencycompany/internal/installer"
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
	})
	if err != nil {
		return err
	}
	cfg.Role = []installer.Role{installer.Dirigent, installer.Vard}[r]

	labels := make([]string, len(disks))
	for i, d := range disks {
		labels[i] = d.String()
	}
	di, err := u.choose("Vilken disk ska systemet installeras på? ALLT PÅ DISKEN RADERAS.", labels)
	if err != nil {
		return err
	}
	disk := disks[di]

	def := "dirigent"
	if cfg.Role == installer.Vard {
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
			u.printf("\r  Kopierar [%s] %3d%%  %s av %s ", bar, pct, installer.HumanSize(done), installer.HumanSize(total))
		},
	}
	u.printf("\n")
	if err := in.Install(ctx, boot, disk.Name, cfg); err != nil {
		return err
	}
	u.printf("\n\nInstallationen är klar. Ta ut USB-minnet och tryck Enter för att starta om.\n")
	if _, err := u.in.ReadString('\n'); err != nil {
		return err
	}
	return exec.Command("systemctl", "reboot").Run()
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
	u.printf("\nFörslaget följer handboken: värden .2 och dirigenten .3 i 10.20.0.0/24. Routern får .1 och tjänsterna .10–.19.\n" +
		"Dirigent och värd måste ligga i samma nät, och samma nät ska väljas i planen.\n")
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
