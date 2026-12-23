// Command ec-install is the installer shown when a machine boots from the
// USB stick. The technician chooses a role (conductor, host or both), a disk,
// a hostname and the network, and the installer copies the system to the disk.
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
	showVersion := flag.Bool("version", false, "print the version and exit")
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
		_, _ = fmt.Fprintf(ui.out, "\nError: %v\n\nPress Enter to start over.\n", err)
		if _, err := ui.in.ReadString('\n'); err != nil {
			return
		}
	}
}

type ui struct {
	in  *bufio.Reader
	out io.Writer
	// checked is true once the search for a newer version is done, and
	// latest is the newer version if the technician chose to install it.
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
		s, err := u.ask("Choose", "")
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		u.printf("Enter a number from 1 to %d.\n", len(options))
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
		return errors.New("found no disk to install on")
	}

	var cfg installer.Config
	r, err := u.choose("Which role should this machine have?", []string{
		"Conductor – shows the interface and builds the environment",
		"Host – runs the company's services and virtual machines",
		"Conductor and host on the same machine – for a small environment with a single server",
	})
	if err != nil {
		return err
	}
	cfg.Role = []installer.Role{installer.Conductor, installer.Host, installer.ConductorAndHost}[r]
	if cfg.Role == installer.ConductorAndHost {
		u.printf("\nThe machine becomes both the conductor and the first host, that is the router. It needs two network cards\n" +
			"(one to the new network and one to the internet). More hosts can be added later.\n")
	}

	labels := make([]string, len(disks))
	for i, d := range disks {
		labels[i] = d.String()
	}
	di, err := u.choose("Which disk should the system be installed on? EVERYTHING ON THE DISK IS ERASED.", labels)
	if err != nil {
		return err
	}
	disk := disks[di]
	if u.latest != nil && disk.SizeBytes < u.latest.Image.Size {
		u.printf("\nThe disk is too small for the new version (%s). The USB stick's version is installed.\n", installer.HumanSize(u.latest.Image.Size))
		u.latest = nil
	}

	def := "dirigent"
	if cfg.Role.RunsHost() {
		def = "vard1"
	}
	for {
		cfg.Hostname, err = u.ask("\nHostname", def)
		if err != nil {
			return err
		}
		if err := installer.ValidHostname(cfg.Hostname); err != nil {
			u.printf("%v\n", err)
			continue
		}
		break
	}

	if cfg.Role.RunsConductor() {
		kb := make([]string, len(installer.Keyboards))
		for i, k := range installer.Keyboards {
			kb[i] = k.Name
		}
		k, err := u.choose("Which keyboard layout does the conductor's screen use?", kb)
		if err != nil {
			return err
		}
		cfg.Keyboard = installer.Keyboards[k].Layout
	}

	if cfg.Network, err = u.network(cfg.Role); err != nil {
		return err
	}
	if cfg.Network.Interface, err = u.nic(cfg.Role); err != nil {
		return err
	}

	u.printf("\nSummary\n")
	if u.latest != nil {
		u.printf("  Version:   %s (downloaded from the internet)\n", u.latest.Version)
	} else {
		u.printf("  Version:   %s (from the USB stick)\n", version.Version)
	}
	u.printf("  Role:      %s\n", map[installer.Role]string{installer.Conductor: "conductor", installer.Host: "host", installer.ConductorAndHost: "conductor and host"}[cfg.Role])
	u.printf("  Disk:      %s\n", disk)
	if cfg.Keyboard != "" {
		u.printf("  Keyboard:  %s\n", cfg.Keyboard)
	}
	u.printf("  Hostname:  %s\n", cfg.Hostname)
	if cfg.Network.Interface != "" {
		u.printf("  Card:      %s\n", cfg.Network.Interface)
		if cfg.Role == installer.Conductor {
			u.printf("             (the other cards are turned off)\n")
		}
	}
	u.printf("  Network:   %s\n", describe(cfg.Network))
	confirm, err := u.ask(fmt.Sprintf("\nEverything on %s is erased. Type YES to install", disk.Dev()), "")
	if err != nil {
		return err
	}
	if !strings.EqualFold(confirm, "YES") {
		return errors.New("the installation was cancelled")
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
			u.printf("\r  %s [%s] %3d%%  %s of %s ", u.label, bar, pct, installer.HumanSize(done), installer.HumanSize(total))
		},
		Log: func(line string) { u.printf("\n  %s", line) },
	}
	u.printf("\n")
	if u.latest != nil {
		u.label = "Downloading"
		err := u.installLatest(ctx, in, boot, disk.Name, cfg)
		if errors.Is(err, installer.ErrSource) && ctx.Err() == nil {
			u.printf("\n\nDownloading the new version failed: %v\nThe USB stick's version is installed instead.\n\n", err)
			u.latest = nil
		} else if err != nil {
			return err
		}
	}
	if u.latest == nil {
		u.label = "Copying"
		if err := in.Install(ctx, boot, disk.Name, cfg); err != nil {
			return err
		}
	}
	u.printf("\n\nThe installation is complete.")
	if u.latest != nil {
		u.printf(" The machine now has version %s.\nThe USB stick has the older version %s; consider rewriting it with the new one (see the handbook).", u.latest.Version, version.Version)
	}
	u.printf("\nRemove the USB stick and press Enter to restart.\n")
	if _, err := u.in.ReadString('\n'); err != nil {
		return err
	}
	return exec.Command("systemctl", "reboot").Run()
}

// checkLatest looks for a newer signed release on the internet (ADR 0019).
// Without internet, or if anything does not check out, the USB stick's
// version is installed.
func (u *ui) checkLatest(ctx context.Context) {
	if release.PublicKey == "" {
		u.printf("\nThis image was built without a release key and does not look for newer versions.\n")
		return
	}
	u.client = &release.Client{HTTP: &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}}}
	u.printf("\nLooking for a newer version on the internet ...\n")
	// The network may need a few seconds to get an address via DHCP.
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
		u.printf("WARNING: the version file on the internet is not signed with the project's key. The USB stick's version %s is installed.\n", version.Version)
		return
	case err != nil:
		u.printf("Could not reach the release page (%v).\nThe USB stick's version %s is installed.\n", err, version.Version)
		return
	case !m.HasImage() || !release.Newer(m.Version, version.Version):
		u.printf("The USB stick has the latest version (%s).\n", version.Version)
		return
	}
	u.printf("\nA newer version is available: %s, built %s. The USB stick has %s.\n",
		m.Version, m.Built.Local().Format("2006-01-02"), version.Version)
	a, err := u.ask(fmt.Sprintf("Install the new version? It is downloaded during the installation (%s). Answer Y or N", installer.HumanSize(m.Image.Size)), "Y")
	if err != nil {
		return
	}
	if strings.EqualFold(a, "n") || strings.EqualFold(a, "no") || strings.EqualFold(a, "nej") {
		u.printf("The USB stick's version %s is installed.\n", version.Version)
		return
	}
	u.latest = m
}

// installLatest downloads the new version and writes it straight to the disk.
// Every part and the whole image are checked against the signed version
// file; an error gives installer.ErrSource, and then the USB stick is
// installed instead.
func (u *ui) installLatest(ctx context.Context, in *installer.Installer, boot, target string, cfg installer.Config) error {
	img, err := u.client.OpenImage(ctx, u.latest)
	if err != nil {
		return fmt.Errorf("%w: %w", installer.ErrSource, err)
	}
	defer func() { _ = img.Close() }()
	return in.InstallFrom(ctx, installer.Source{R: img, Size: img.Size(), Name: "version " + u.latest.Version}, boot, target, cfg)
}

// nic asks which card goes to the company network, if there are several.
// On a host the other cards get DHCP, for example a card facing the
// internet. On a conductor they are turned off.
func (u *ui) nic(role installer.Role) (string, error) {
	nics, err := installer.ListNICs("/sys")
	if err != nil || len(nics) < 2 {
		return "", nil //nolint:nilerr // one card or none: match all, as before
	}
	labels := make([]string, len(nics))
	for i, n := range nics {
		labels[i] = n.String()
	}
	q := "Which network card goes to the company's new network (LAN)? The other cards get an address via DHCP, for example a card facing the internet."
	if role == installer.Conductor {
		q = "Which network card goes to the company's new network (LAN)? The conductor only uses that card and turns the others off; it reaches the internet via the router."
	}
	i, err := u.choose(q, labels)
	if err != nil {
		return "", err
	}
	return nics[i].Name, nil
}

func (u *ui) network(role installer.Role) (installer.Network, error) {
	var n installer.Network
	if role == installer.ConductorAndHost {
		// The machine becomes the router and the new network's DHCP server,
		// so its LAN address must be static. DHCP here would give it an
		// address in whatever network the LAN cable happens to be in.
		u.printf("\nThe machine becomes the router, so its LAN address is static. The WAN card gets its address via DHCP.\n" +
			"The suggestion follows the handbook: the machine gets .2 in 10.20.0.0/24. The router gets .1 and the services .10–.25.\n" +
			"The same network must be chosen in the plan. Choose a network that is not already used by the old network.\n")
	} else {
		c, err := u.choose("How should the machine get its IP address?", []string{
			"Static address (recommended, the network has no DHCP yet)",
			"DHCP",
		})
		if err != nil {
			return n, err
		}
		if c == 1 {
			n.DHCP = true
			return n, nil
		}
		u.printf("\nThe suggestion follows the handbook: the host .2 and the conductor .3 in 10.20.0.0/24. The router gets .1 and the services .10–.25.\n" +
			"The conductor and the host must be in the same network, and the same network must be chosen in the plan.\n")
	}
	for {
		s, err := u.ask("Address with prefix", installer.SuggestedAddress(role).String())
		if err != nil {
			return n, err
		}
		if n.Address, err = netip.ParsePrefix(s); err == nil {
			break
		}
		u.printf("Invalid address.\n")
	}
	gw := installer.SuggestedGateway(role, n.Address)
	def := noAddress
	u.printf("\nThe gateway and DNS server below are for the company's new network (LAN), not for the internet (WAN).\n")
	if gw.IsValid() {
		def = gw.String()
		u.printf("The default is the new router's address. It starts answering when the plan has set up the router.\n")
	} else {
		u.printf("The default is none, since the host that becomes the router reaches the internet via its WAN card,\n" +
			"which gets its own address and gateway via DHCP.\n")
	}
	u.printf("Press Enter to accept the default in square brackets.\n")
	for {
		s, err := u.ask("Gateway on the LAN", def)
		if err != nil {
			return n, err
		}
		if isNone(s) {
			break
		}
		if n.Gateway, err = netip.ParseAddr(s); err == nil {
			break
		}
		u.printf("Invalid address. Type %s for no gateway.\n", noAddress)
	}
	def = noAddress
	if n.Gateway.IsValid() {
		def = n.Gateway.String()
	}
	for {
		s, err := u.ask("DNS server on the LAN", def)
		if err != nil {
			return n, err
		}
		if isNone(s) {
			return n, nil
		}
		if a, err := netip.ParseAddr(s); err == nil {
			n.DNS = []netip.Addr{a}
			return n, nil
		}
		u.printf("Invalid address. Type %s for no DNS server.\n", noAddress)
	}
}

// noAddress is the shown default, and an accepted answer, when the machine
// should have no gateway or DNS server on the LAN.
const noAddress = "none"

func isNone(s string) bool {
	return s == "-" || strings.EqualFold(s, noAddress)
}

// describe is the network's line in the summary.
func describe(n installer.Network) string {
	if n.DHCP {
		return "DHCP"
	}
	if !n.Gateway.IsValid() {
		return n.Address.String() + ", no gateway on the LAN"
	}
	return fmt.Sprintf("%s via %s", n.Address, n.Gateway)
}

// lock makes sure only one console installs at a time.
func lock() (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("an installation is already running on another screen")
	}
	return func() { _ = f.Close() }, nil
}
