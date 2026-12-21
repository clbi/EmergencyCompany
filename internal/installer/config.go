package installer

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clbi/emergencycompany/internal/roll"
)

// Role är maskinens roll.
type Role string

// Roller.
const (
	Dirigent Role = "dirigent"
	Vard     Role = "vard"
	// DirigentOchVard är båda rollerna på samma maskin (ADR 0023), för
	// små företag med en enda server.
	DirigentOchVard Role = roll.SammaMaskin
)

// RunsDirigent säger om rollen kör dirigenten.
func (r Role) RunsDirigent() bool { return r == Dirigent || r == DirigentOchVard }

// RunsHost säger om rollen kör värdagenten.
func (r Role) RunsHost() bool { return r == Vard || r == DirigentOchVard }

// Network är nätverksinställningen för den installerade maskinen.
type Network struct {
	// Interface är nätverkskortet mot företagets nya nät. Tomt betyder alla
	// trådbundna kort (maskiner med ett enda kort). Övriga kort får DHCP, till
	// exempel ett kort mot internet på en värd som blir router.
	Interface string
	DHCP      bool
	Address   netip.Prefix // till exempel 10.20.0.2/24
	Gateway   netip.Addr   // kan vara ogiltig (ingen)
	DNS       []netip.Addr
}

// Config är allt som skrivs in på den installerade maskinen.
type Config struct {
	Role     Role
	Hostname string
	Network  Network
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostname kontrollerar ett värdnamn.
func ValidHostname(s string) error {
	if !hostnameRE.MatchString(s) {
		return errors.New("värdnamnet får bara innehålla a–z, 0–9 och bindestreck, högst 63 tecken")
	}
	return nil
}

// Validate kontrollerar konfigurationen.
func (c Config) Validate() error {
	if !c.Role.RunsDirigent() && !c.Role.RunsHost() {
		return fmt.Errorf("okänd roll %q", c.Role)
	}
	if err := ValidHostname(c.Hostname); err != nil {
		return err
	}
	if c.Network.Interface != "" && !ifaceRE.MatchString(c.Network.Interface) {
		return fmt.Errorf("ogiltigt nätverkskort %q", c.Network.Interface)
	}
	if !c.Network.DHCP && !c.Network.Address.IsValid() {
		return errors.New("statisk adress saknas")
	}
	return nil
}

// fstab monterar roten skrivbar (den växer till hela disken) och /dev/shm
// utan körbara filer, enheter och setuid (ADR 0016).
const fstab = "# Skapad av ec-install. Roten monteras skrivbar och växer till hela disken.\n" +
	"/dev/gpt-auto-root / auto rw,x-systemd.growfs 0 0\n" +
	"tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"

// Files returnerar filerna som ska skrivas i målets rotfilsystem, med
// sökvägar relativa till roten.
func (c Config) Files() map[string]string {
	files := map[string]string{
		"etc/hostname":                      c.Hostname + "\n",
		"etc/emergencycompany/roll":         string(c.Role) + "\n",
		"etc/fstab":                         fstab,
		"etc/repart.d/50-root.conf":         "[Partition]\nType=root\n",
		"etc/systemd/network/10-ec.network": c.networkFile(),
	}
	if c.Role.RunsHost() {
		// VM:ar ansluts till bryggan br0, som får maskinens adress.
		files["etc/systemd/network/05-br0.netdev"] = "[NetDev]\nName=br0\nKind=bridge\n"
		files["etc/systemd/network/06-uplink.network"] = "[Match]\n" + c.match() + "\n[Network]\nBridge=br0\n"
	}
	return files
}

// Links returnerar symlänkar som ska skapas (sökväg -> mål), för att slå på
// rollens tjänst.
func (c Config) Links() map[string]string {
	links := map[string]string{}
	wants := func(target, svc string) {
		links["etc/systemd/system/"+target+".wants/"+svc] = "/usr/lib/systemd/system/" + svc
	}
	if c.Role.RunsHost() {
		wants("multi-user.target", "ec-vardagent.service")
	}
	if c.Role.RunsDirigent() {
		wants("multi-user.target", "ec-dirigent.service")
		// GUI:t visas också på dirigentens egen skärm.
		wants("multi-user.target", "ec-kiosk.service")
	}
	if c.Role == Dirigent {
		// Dirigenten har en egen brandvägg som bara släpper in GUI:t och
		// värdarnas annonser (ADR 0016). På en maskin som också är värd
		// gör värdens brandvägg det i stället (ADR 0023): två tabeller med
		// policy drop skulle stoppa både tjänsterna och routningen.
		wants("sysinit.target", "ec-brandvagg.service")
	}
	return links
}

func (c Config) match() string {
	if c.Network.Interface != "" {
		return "Name=" + c.Network.Interface + "\n"
	}
	return "Type=ether\nName=en* eth*\n"
}

func (c Config) networkFile() string {
	var b strings.Builder
	b.WriteString("[Match]\n")
	if c.Role.RunsHost() {
		b.WriteString("Name=br0\n")
	} else {
		b.WriteString(c.match())
	}
	b.WriteString("\n[Network]\n")
	if c.Network.DHCP {
		b.WriteString("DHCP=yes\n")
	} else {
		fmt.Fprintf(&b, "Address=%s\n", c.Network.Address)
		if c.Network.Gateway.IsValid() {
			fmt.Fprintf(&b, "Gateway=%s\n", c.Network.Gateway)
		}
		for _, d := range c.Network.DNS {
			fmt.Fprintf(&b, "DNS=%s\n", d)
		}
	}
	return b.String()
}

// WriteRoot skriver konfigurationen i ett monterat rotfilsystem.
func (c Config) WriteRoot(root string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	for rel, content := range c.Files() {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
	}
	for rel, target := range c.Links() {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		_ = os.Remove(p)
		if err := os.Symlink(target, p); err != nil {
			return err
		}
	}
	// Den installerade maskinen ska få ett eget maskin-ID vid första start.
	_ = os.Remove(filepath.Join(root, "etc/machine-id"))
	return os.WriteFile(filepath.Join(root, "etc/machine-id"), []byte("uninitialized\n"), 0o444)
}

// SuggestedAddress är adressen installationsprogrammet föreslår för rollen i
// standardnätet 10.20.0.0/24: värden (som blir router) får .2 och dirigenten
// .3. Routern tar .1 när planen kört, och tjänsterna .10–.19. En maskin med
// båda rollerna är värd och får .2.
func SuggestedAddress(r Role) netip.Prefix {
	if r.RunsHost() {
		return netip.MustParsePrefix("10.20.0.2/24")
	}
	return netip.MustParsePrefix("10.20.0.3/24")
}

// SuggestedGateway är gateway och DNS som föreslås för en adress. Dirigenten
// når internet (till exempel Microsoft 365) genom routern, som får nätets
// första adress. Värden är själv routern och har ingen gateway på LAN.
func SuggestedGateway(r Role, addr netip.Prefix) netip.Addr {
	if r.RunsHost() || !addr.IsValid() || !addr.Addr().Is4() {
		return netip.Addr{}
	}
	return addr.Masked().Addr().Next()
}
