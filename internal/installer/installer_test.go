package installer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeSys(t *testing.T) string {
	sys := t.TempDir()
	// sda: the USB stick with two partitions, nvme0n1: target disk, loop0: to be skipped.
	write(t, sys+"/block/sda/size", "15000000\n")
	write(t, sys+"/block/sda/removable", "1\n")
	write(t, sys+"/block/sda/sda1/partition", "1\n")
	write(t, sys+"/block/sda/sda1/start", "2048\n")
	write(t, sys+"/block/sda/sda1/size", "1048576\n")
	write(t, sys+"/block/sda/sda2/partition", "2\n")
	write(t, sys+"/block/sda/sda2/start", "1050624\n")
	write(t, sys+"/block/sda/sda2/size", "4000000\n")
	write(t, sys+"/block/nvme0n1/size", "1000215216\n")
	write(t, sys+"/block/nvme0n1/device/model", "Samsung SSD 980   \n")
	write(t, sys+"/block/loop0/size", "100\n")
	if err := os.MkdirAll(sys+"/class/block", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sys+"/block/sda/sda2", sys+"/class/block/sda2"); err != nil {
		t.Fatal(err)
	}
	return sys
}

func TestDisks(t *testing.T) {
	sys := fakeSys(t)
	boot, err := DiskOf(sys, "sda2")
	if err != nil || boot != "sda" {
		t.Fatalf("DiskOf: %q %v", boot, err)
	}
	disks, err := ListDisks(sys, boot)
	if err != nil {
		t.Fatal(err)
	}
	if len(disks) != 1 || disks[0].Name != "nvme0n1" || disks[0].Model != "Samsung SSD 980" {
		t.Fatalf("%+v", disks)
	}
	if got := disks[0].String(); !strings.Contains(got, "512.1 GB") {
		t.Fatalf("storlek: %s", got)
	}
	parts, _ := Partitions(sys, "sda")
	if len(parts) != 2 || UsedBytes(parts) != (1050624+4000000)*512 {
		t.Fatalf("%+v %d", parts, UsedBytes(parts))
	}
	if PartitionDev("nvme0n1", 2) != "/dev/nvme0n1p2" || PartitionDev("sda", 2) != "/dev/sda2" {
		t.Fatal("PartitionDev")
	}
}

func TestWriteRoot(t *testing.T) {
	root := t.TempDir()
	cfg := Config{Role: Host, Hostname: "vard1", Network: Network{
		Interface: "enp1s0",
		Address:   netip.MustParsePrefix("10.20.0.5/24"),
		Gateway:   netip.MustParseAddr("10.20.0.1"),
		DNS:       []netip.Addr{netip.MustParseAddr("10.20.0.1")},
	}}
	if err := cfg.WriteRoot(root); err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if read("etc/emergencycompany/roll") != "vard\n" || read("etc/hostname") != "vard1\n" {
		t.Fatal("role or hostname")
	}
	net := read("etc/systemd/network/10-ec.network")
	for _, want := range []string{"Name=br0", "Address=10.20.0.5/24", "Gateway=10.20.0.1", "DNS=10.20.0.1"} {
		if !strings.Contains(net, want) {
			t.Errorf("missing %q in\n%s", want, net)
		}
	}
	if up := read("etc/systemd/network/06-uplink.network"); !strings.Contains(up, "Name=enp1s0\n") || strings.Contains(up, "eth*") {
		t.Errorf("only the chosen card should be bridged:\n%s", up)
	}
	link, err := os.Readlink(filepath.Join(root, "etc/systemd/system/multi-user.target.wants/ec-vardagent.service"))
	if err != nil || link != "/usr/lib/systemd/system/ec-vardagent.service" {
		t.Fatalf("the service was not enabled: %q %v", link, err)
	}
	if !strings.Contains(read("etc/fstab"), "/dev/shm tmpfs rw,nosuid,nodev,noexec") {
		t.Fatal("fstab lacks a hardened /dev/shm")
	}
	if !strings.Contains(read("etc/fstab"), "x-systemd.growfs") {
		t.Fatal("fstab")
	}
	if _, ok := cfg.Links()["etc/systemd/system/multi-user.target.wants/ec-kiosk.service"]; ok {
		t.Fatal("the kiosk should only be enabled for the conductor")
	}
	d := Config{Role: Conductor, Hostname: "dirigent"}
	if d.Links()["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"] != "/usr/lib/systemd/system/ec-brandvagg.service" {
		t.Fatalf("the firewall was not enabled for the conductor: %v", d.Links())
	}
	if _, ok := cfg.Links()["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"]; ok {
		t.Fatal("the conductor's firewall should not be enabled for hosts")
	}
	if d.Links()["etc/systemd/system/multi-user.target.wants/ec-kiosk.service"] != "/usr/lib/systemd/system/ec-kiosk.service" {
		t.Fatalf("the kiosk was not enabled for the conductor: %v", d.Links())
	}

	bad := Config{Role: "annat", Hostname: "x"}
	if err := bad.WriteRoot(t.TempDir()); err == nil {
		t.Fatal("an invalid role was accepted")
	}
	if err := ValidHostname("Inte_OK"); err == nil {
		t.Fatal("an invalid hostname was accepted")
	}
}

func TestDirigentOchVard(t *testing.T) {
	cfg := Config{Role: ConductorAndHost, Hostname: "server", Network: Network{Address: SuggestedAddress(ConductorAndHost)}}
	if cfg.Network.Address.String() != "10.20.0.2/24" || SuggestedGateway(ConductorAndHost, cfg.Network.Address).IsValid() {
		t.Fatal("the machine is the router: .2 without a gateway")
	}
	root := t.TempDir()
	if err := cfg.WriteRoot(root); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/emergencycompany/roll"))
	if string(b) != "dirigent-och-vard\n" {
		t.Fatalf("role %q", b)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/network/05-br0.netdev")); err != nil {
		t.Fatal("the bridge br0 is missing")
	}
	links := cfg.Links()
	for _, svc := range []string{"ec-dirigent", "ec-vardagent", "ec-kiosk"} {
		if _, ok := links["etc/systemd/system/multi-user.target.wants/"+svc+".service"]; !ok {
			t.Errorf("%s was not enabled: %v", svc, links)
		}
	}
	if _, ok := links["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"]; ok {
		t.Fatal("the conductor's firewall would stop the host's services and the routing")
	}
}

func TestListNICs(t *testing.T) {
	sys := t.TempDir()
	mk := func(name, mac, carrier string, physical bool) {
		d := filepath.Join(sys, "class", "net", name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "address"), []byte(mac+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "carrier"), []byte(carrier+"\n"), 0o644)
		if physical {
			_ = os.MkdirAll(filepath.Join(d, "device"), 0o755)
		}
	}
	mk("lo", "00:00:00:00:00:00", "1", false)
	mk("br0", "52:54:00:00:00:01", "1", false)
	mk("enp2s0", "52:54:00:00:00:02", "0", true)
	mk("enp1s0", "52:54:00:00:00:01", "1", true)
	nics, err := ListNICs(sys)
	if err != nil {
		t.Fatal(err)
	}
	if len(nics) != 2 || nics[0].Name != "enp1s0" || !nics[0].Carrier || nics[1].Carrier || nics[1].MAC != "52:54:00:00:00:02" {
		t.Fatalf("%+v", nics)
	}
}

func TestSuggestedNetwork(t *testing.T) {
	if a := SuggestedAddress(Host); a.String() != "10.20.0.2/24" {
		t.Errorf("host: %s", a)
	}
	d := SuggestedAddress(Conductor)
	if d.String() != "10.20.0.3/24" {
		t.Errorf("dirigent: %s", d)
	}
	if gw := SuggestedGateway(Conductor, d); gw.String() != "10.20.0.1" {
		t.Errorf("gateway: %s", gw)
	}
	if gw := SuggestedGateway(Conductor, netip.MustParsePrefix("192.168.5.7/24")); gw.String() != "192.168.5.1" {
		t.Errorf("gateway in another network: %s", gw)
	}
	if gw := SuggestedGateway(Host, SuggestedAddress(Host)); gw.IsValid() {
		t.Errorf("the host should have no gateway: %s", gw)
	}
}

type finishReader struct {
	io.Reader
	err error
}

func (f finishReader) Finish() error { return f.err }

func TestCopyChecksSource(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(dst, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	in := &Installer{}
	data := strings.Repeat("x", 1000)
	src := Source{R: finishReader{Reader: strings.NewReader(data)}, Size: 1000, Name: "test"}
	if err := in.copy(context.Background(), src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != data {
		t.Fatal("wrong content on the target disk")
	}
	src = Source{R: finishReader{Reader: strings.NewReader(data), err: errors.New("wrong checksum")}, Size: 1000, Name: "test"}
	if err := in.copy(context.Background(), src, dst); !errors.Is(err, ErrSource) {
		t.Fatalf("error from Finish gave %v", err)
	}
	src = Source{R: strings.NewReader(data[:10]), Size: 1000, Name: "test"}
	if err := in.copy(context.Background(), src, dst); !errors.Is(err, ErrSource) {
		t.Fatalf("a too short source gave %v", err)
	}
}

// A conductor with several cards only uses the LAN card: the others must not
// get DHCP from the image's 90-dhcp.network and land in the external network.
func TestDirigentOtherCardsOff(t *testing.T) {
	two := Config{Role: Conductor, Hostname: "dirigent", Network: Network{Interface: "enp2s0", Address: SuggestedAddress(Conductor)}}
	files := two.Files()
	if !strings.Contains(files["etc/systemd/network/10-ec.network"], "Name=enp2s0\n") {
		t.Fatalf("the LAN card is not matched:\n%s", files["etc/systemd/network/10-ec.network"])
	}
	off, ok := files["etc/systemd/network/11-ec-other.network"]
	if !ok || !strings.Contains(off, "ActivationPolicy=down") || !strings.Contains(off, "DHCP=no") {
		t.Fatalf("the other cards are not turned off:\n%s", off)
	}
	// systemd-networkd takes the first matching file in name order: the LAN
	// card's file must come before, the image's DHCP file after.
	order := []string{"10-ec.network", "11-ec-other.network", "90-dhcp.network"}
	if !sort.StringsAreSorted(order) {
		t.Fatalf("file order: %v", order)
	}
	one := Config{Role: Conductor, Hostname: "dirigent", Network: Network{Address: SuggestedAddress(Conductor)}}
	if _, ok := one.Files()["etc/systemd/network/11-ec-other.network"]; ok {
		t.Fatal("a conductor with one card should not turn anything off")
	}
	for _, r := range []Role{Host, ConductorAndHost} {
		h := Config{Role: r, Hostname: "vard1", Network: Network{Interface: "enp2s0", Address: SuggestedAddress(r)}}
		if _, ok := h.Files()["etc/systemd/network/11-ec-other.network"]; ok {
			t.Fatalf("%s: the WAN card must keep DHCP", r)
		}
	}
}

func TestStaleBootEntries(t *testing.T) {
	const (
		oldDisk = "11111111-1111-4111-8111-111111111111" // on the target before the installation
		gone    = "22222222-2222-4222-8222-222222222222" // from an even earlier installation
		usb     = "33333333-3333-4333-8333-333333333333"
		other   = "44444444-4444-4444-8444-444444444444" // another disk in the machine
	)
	hd := func(guid, file string) string {
		return "\tHD(1,GPT," + guid + ",0x800,0x100000)/File(" + file + ")"
	}
	const fallback, sdboot = `\EFI\BOOT\BOOTX64.EFI`, `\EFI\systemd\systemd-bootx64.efi`
	entries := parseBootEntries("BootCurrent: 0005\nTimeout: 1 seconds\nBootOrder: 0004,0003,0005,0000\n" +
		"Boot0000* UEFI Shell\tFvVol(...)\n" +
		"Boot0001* Windows Boot Manager" + hd(oldDisk, `\EFI\Microsoft\Boot\bootmgfw.efi`) + "\n" +
		"Boot0002* Windows Boot Manager" + hd(other, `\EFI\Microsoft\Boot\bootmgfw.efi`) + "\n" +
		"Boot0003* EmergencyCompany" + hd(gone, sdboot) + "\n" +
		"Boot0004* UEFI OS" + hd(strings.ToUpper(gone), fallback) + "..BO\n" +
		"      dp: 04 01 2a 00 / 7f ff 04 00\n" +
		"Boot0005* UEFI: SanDisk USB, Partition 1" + hd(usb, fallback) + "\n" +
		"Boot0006  UEFI OS" + hd(oldDisk, fallback) + "\n" +
		"Boot0007* ubuntu" + hd(gone, `\EFI\ubuntu\shimx64.efi`) + "\n" +
		"Boot0008* Linux Boot Manager\tHD(1,GPT," + gone + ",0x800,0x100000)/" + sdboot + "\n" +
		"Boot0009* UEFI OS" + hd(other, fallback) + "\n" +
		"Boot000A EmergencyCompany\n" +
		"Boot000B* EmergencyCompany Old\tPciRoot(0x0)\n")
	nums := func(present map[string]bool) string {
		var n []string
		for _, e := range staleBootEntries(entries, map[string]bool{oldDisk: true}, present) {
			n = append(n, e.Num)
		}
		return strings.Join(n, ",")
	}
	if got, want := nums(map[string]bool{usb: true, other: true}), "0001,0003,0004,0006,0008,000A"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// Disks installed before #172 have the same GUIDs as the USB stick: the
	// stick's entries must stay.
	if got, want := nums(map[string]bool{usb: true, other: true, oldDisk: true}), "0003,0004,0008,000A"; got != want {
		t.Fatalf("shared GUID: got %s, want %s", got, want)
	}
	if got, want := nums(nil), "0003,000A"; got != want {
		t.Fatalf("unknown partitions: got %s, want %s", got, want)
	}
}

func TestNewGUIDCommands(t *testing.T) {
	cmds := newGUIDCommands("/dev/nvme0n1", []Partition{{Number: 1}, {Number: 2}})
	if len(cmds) != 3 || cmds[0][0] != "--disk-id" || cmds[1][0] != "--part-uuid" || cmds[2][2] != "2" {
		t.Fatalf("got %v", cmds)
	}
	re := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)
	seen := map[string]bool{}
	for _, c := range cmds {
		g := c[len(c)-1]
		if !re.MatchString(g) || seen[g] {
			t.Fatalf("bad or repeated GUID %q in %v", g, cmds)
		}
		seen[g] = true
	}
}

func TestKeyboard(t *testing.T) {
	c := Config{Role: ConductorAndHost, Hostname: "server", Keyboard: "no", Network: Network{Address: SuggestedAddress(ConductorAndHost)}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if f := c.Files()["etc/systemd/system/ec-kiosk.service.d/keyboard.conf"]; !strings.Contains(f, "Environment=XKB_DEFAULT_LAYOUT=no\n") {
		t.Fatalf("drop-in: %q", f)
	}
	h := Config{Role: Host, Hostname: "vard1", Keyboard: "no", Network: Network{Address: SuggestedAddress(Host)}}
	if _, ok := h.Files()["etc/systemd/system/ec-kiosk.service.d/keyboard.conf"]; ok {
		t.Fatal("a host has no kiosk")
	}
	c.Keyboard = "se;rm"
	if c.Validate() == nil {
		t.Fatal("an invalid layout was accepted")
	}
	if Keyboards[0].Layout != "se" {
		t.Fatal("Swedish should be the default")
	}
}
