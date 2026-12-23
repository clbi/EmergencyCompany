// Command ec-network is the menu on an installed machine's second console
// (Alt+F2) for changing the network settings from the installation, for when
// they are wrong and the conductor's web page cannot be reached (ADR 0036).
// It can only change the network: whoever stands at the machine could anyway
// start it from a USB stick.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/emergencycompany/internal/banner"
	"github.com/clbi/emergencycompany/internal/netconfig"
	"github.com/clbi/emergencycompany/internal/role"
	"github.com/clbi/emergencycompany/internal/version"
)

// keepFor is how long the technician has to say that the new settings work.
const keepFor = 3 * time.Minute

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-version" {
		fmt.Println(version.Version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	m := netconfig.NewManager(role.Path, slog.New(slog.DiscardHandler))
	if m == nil {
		fmt.Println("This machine is not installed. The network is chosen in the installer.")
		os.Exit(1)
	}
	u := &ui{in: bufio.NewReader(os.Stdin), out: os.Stdout, m: m, addrs: banner.Addresses}
	for {
		err := u.run(ctx)
		if ctx.Err() != nil || errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			u.printf("\nError: %v\n", err)
		}
		if _, err := u.ask("\nPress Enter to continue", ""); err != nil {
			return
		}
	}
}

// manager is netconfig.Manager; tests replace it.
type manager interface {
	Current() (netconfig.Network, error)
	NICs() ([]netconfig.NIC, error)
	Check(n netconfig.Network) error
	Apply(ctx context.Context, n netconfig.Network, keep time.Duration) error
	Confirm() error
	Revert(ctx context.Context) error
	Pending() *netconfig.Pending
}

type ui struct {
	in    *bufio.Reader
	out   io.Writer
	m     manager
	addrs func() []string
}

func (u *ui) printf(format string, a ...any) { _, _ = fmt.Fprintf(u.out, format, a...) }

func (u *ui) ask(prompt, def string) (string, error) {
	if def != "" {
		prompt += " [" + def + "]"
	}
	u.printf("%s: ", prompt)
	line, err := u.in.ReadString('\n')
	if err != nil {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

func (u *ui) run(ctx context.Context) error {
	u.printf("\033[2J\033[H")
	u.printf("==============================================\n")
	u.printf("  EmergencyCompany – network settings\n")
	u.printf("==============================================\n\n")
	cur, err := u.m.Current()
	if err != nil {
		return err
	}
	nics, err := u.m.NICs()
	if err != nil {
		return err
	}
	u.printf("Company network (LAN): %s\n", cur)
	u.printf("Addresses right now:   %s\n", strings.Join(u.addrs(), ", "))
	u.printf("Network cards:\n")
	for _, n := range nics {
		u.printf("  %s\n", n)
	}
	if p := u.m.Pending(); p != nil {
		u.printf("\nA change to %s is not confirmed. The old settings come back in %d s.\n", p.New, p.Left)
		return u.confirm(ctx)
	}
	u.printf("\n  1) Change the settings\n  2) Show again\n")
	c, err := u.ask("Choose", "")
	if err != nil {
		return err
	}
	if c != "1" {
		return nil
	}
	n, err := u.settings(cur, nics)
	if err != nil {
		return err
	}
	if n.Equal(cur) {
		u.printf("\nNothing is changed.\n")
		return nil
	}
	if err := u.m.Check(n); err != nil {
		return err
	}
	u.printf("\nNow:    %s\nChange: %s\n", cur, n)
	yes, err := u.ask("\nChange the network settings? Type YES", "")
	if err != nil {
		return err
	}
	if !strings.EqualFold(yes, "YES") {
		u.printf("\nNothing is changed.\n")
		return nil
	}
	if err := u.m.Apply(ctx, n, keepFor); err != nil {
		return err
	}
	u.printf("\nChanged. Try the conductor's web page from another computer now.\n")
	return u.confirm(ctx)
}

// confirm asks whether the change is to be kept. The old settings come back by
// themselves if nobody answers.
func (u *ui) confirm(ctx context.Context) error {
	yes, err := u.ask(fmt.Sprintf("Type YES within %d minutes to keep the new settings, or NO to go back", int(keepFor.Minutes())), "")
	if err != nil {
		return err
	}
	if strings.EqualFold(yes, "YES") {
		if err := u.m.Confirm(); err != nil {
			return err
		}
		u.printf("\nThe new settings are kept. If you moved the cables between the cards, also check the card\n" +
			"to the internet (WAN) on the Network page in the conductor's web page.\n")
		return nil
	}
	if err := u.m.Revert(ctx); err != nil {
		return err
	}
	u.printf("\nThe old settings are back.\n")
	return nil
}

func (u *ui) settings(cur netconfig.Network, nics []netconfig.NIC) (netconfig.Network, error) {
	n := cur
	u.printf("\nPress Enter to keep what is in square brackets.\n")
	if len(nics) > 1 {
		u.printf("\nNetwork card to the company's network (LAN):\n")
		def := ""
		for i, c := range nics {
			u.printf("  %d) %s\n", i+1, c)
			if c.Name == cur.Interface {
				def = strconv.Itoa(i + 1)
			}
		}
		for {
			s, err := u.ask("Card", def)
			if err != nil {
				return n, err
			}
			if i, err := strconv.Atoi(s); err == nil && i >= 1 && i <= len(nics) {
				n.Interface = nics[i-1].Name
				break
			}
			u.printf("Enter a number from 1 to %d.\n", len(nics))
		}
	}
	def := ""
	if cur.Address.IsValid() {
		def = cur.Address.String()
	}
	for {
		s, err := u.ask("Address with prefix, for example 10.20.0.2/24", def)
		if err != nil {
			return n, err
		}
		if n.Address, err = netip.ParsePrefix(s); err == nil {
			n.DHCP = false
			break
		}
		u.printf("Invalid address.\n")
	}
	var err error
	if n.Gateway, err = u.addr("Gateway on the LAN", cur.Gateway); err != nil {
		return n, err
	}
	var dns netip.Addr
	if len(cur.DNS) > 0 {
		dns = cur.DNS[0]
	}
	d, err := u.addr("DNS server on the LAN", dns)
	if err != nil {
		return n, err
	}
	if d != dns {
		n.DNS = nil
		if d.IsValid() {
			n.DNS = []netip.Addr{d}
		}
	}
	return n, nil
}

func (u *ui) addr(prompt string, cur netip.Addr) (netip.Addr, error) {
	def := "none"
	if cur.IsValid() {
		def = cur.String()
	}
	for {
		s, err := u.ask(prompt, def)
		if err != nil {
			return cur, err
		}
		if s == "-" || strings.EqualFold(s, "none") {
			return netip.Addr{}, nil
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return a, nil
		}
		u.printf("Invalid address. Type none for no address.\n")
	}
}
