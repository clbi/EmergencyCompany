package installer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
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
	// sda: USB-minnet med två partitioner, nvme0n1: måldisk, loop0: ska hoppas över.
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
	cfg := Config{Role: Vard, Hostname: "vard1", Network: Network{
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
		t.Fatal("roll eller värdnamn")
	}
	net := read("etc/systemd/network/10-ec.network")
	for _, want := range []string{"Name=br0", "Address=10.20.0.5/24", "Gateway=10.20.0.1", "DNS=10.20.0.1"} {
		if !strings.Contains(net, want) {
			t.Errorf("saknar %q i\n%s", want, net)
		}
	}
	if up := read("etc/systemd/network/06-uplink.network"); !strings.Contains(up, "Name=enp1s0\n") || strings.Contains(up, "eth*") {
		t.Errorf("bara valt kort ska bryggas:\n%s", up)
	}
	link, err := os.Readlink(filepath.Join(root, "etc/systemd/system/multi-user.target.wants/ec-vardagent.service"))
	if err != nil || link != "/usr/lib/systemd/system/ec-vardagent.service" {
		t.Fatalf("tjänsten slogs inte på: %q %v", link, err)
	}
	if !strings.Contains(read("etc/fstab"), "/dev/shm tmpfs rw,nosuid,nodev,noexec") {
		t.Fatal("fstab saknar härdad /dev/shm")
	}
	if !strings.Contains(read("etc/fstab"), "x-systemd.growfs") {
		t.Fatal("fstab")
	}
	if _, ok := cfg.Links()["etc/systemd/system/multi-user.target.wants/ec-kiosk.service"]; ok {
		t.Fatal("kiosken ska bara slås på för dirigenten")
	}
	d := Config{Role: Dirigent, Hostname: "dirigent"}
	if d.Links()["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"] != "/usr/lib/systemd/system/ec-brandvagg.service" {
		t.Fatalf("brandväggen slogs inte på för dirigenten: %v", d.Links())
	}
	if _, ok := cfg.Links()["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"]; ok {
		t.Fatal("dirigentens brandvägg ska inte slås på för värdar")
	}
	if d.Links()["etc/systemd/system/multi-user.target.wants/ec-kiosk.service"] != "/usr/lib/systemd/system/ec-kiosk.service" {
		t.Fatalf("kiosken slogs inte på för dirigenten: %v", d.Links())
	}

	bad := Config{Role: "annat", Hostname: "x"}
	if err := bad.WriteRoot(t.TempDir()); err == nil {
		t.Fatal("ogiltig roll godtogs")
	}
	if err := ValidHostname("Inte_OK"); err == nil {
		t.Fatal("ogiltigt värdnamn godtogs")
	}
}

func TestDirigentOchVard(t *testing.T) {
	cfg := Config{Role: DirigentOchVard, Hostname: "server", Network: Network{Address: SuggestedAddress(DirigentOchVard)}}
	if cfg.Network.Address.String() != "10.20.0.2/24" || SuggestedGateway(DirigentOchVard, cfg.Network.Address).IsValid() {
		t.Fatal("maskinen är routern: .2 utan gateway")
	}
	root := t.TempDir()
	if err := cfg.WriteRoot(root); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/emergencycompany/roll"))
	if string(b) != "dirigent-och-vard\n" {
		t.Fatalf("roll %q", b)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/network/05-br0.netdev")); err != nil {
		t.Fatal("bryggan br0 saknas")
	}
	links := cfg.Links()
	for _, svc := range []string{"ec-dirigent", "ec-vardagent", "ec-kiosk"} {
		if _, ok := links["etc/systemd/system/multi-user.target.wants/"+svc+".service"]; !ok {
			t.Errorf("%s slogs inte på: %v", svc, links)
		}
	}
	if _, ok := links["etc/systemd/system/sysinit.target.wants/ec-brandvagg.service"]; ok {
		t.Fatal("dirigentens brandvägg skulle stoppa värdens tjänster och routningen")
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
	if a := SuggestedAddress(Vard); a.String() != "10.20.0.2/24" {
		t.Errorf("värd: %s", a)
	}
	d := SuggestedAddress(Dirigent)
	if d.String() != "10.20.0.3/24" {
		t.Errorf("dirigent: %s", d)
	}
	if gw := SuggestedGateway(Dirigent, d); gw.String() != "10.20.0.1" {
		t.Errorf("gateway: %s", gw)
	}
	if gw := SuggestedGateway(Dirigent, netip.MustParsePrefix("192.168.5.7/24")); gw.String() != "192.168.5.1" {
		t.Errorf("gateway i annat nät: %s", gw)
	}
	if gw := SuggestedGateway(Vard, SuggestedAddress(Vard)); gw.IsValid() {
		t.Errorf("värden ska inte ha gateway: %s", gw)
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
		t.Fatal("fel innehåll på måldisken")
	}
	src = Source{R: finishReader{Reader: strings.NewReader(data), err: errors.New("fel kontrollsumma")}, Size: 1000, Name: "test"}
	if err := in.copy(context.Background(), src, dst); !errors.Is(err, ErrSource) {
		t.Fatalf("fel från Finish gav %v", err)
	}
	src = Source{R: strings.NewReader(data[:10]), Size: 1000, Name: "test"}
	if err := in.copy(context.Background(), src, dst); !errors.Is(err, ErrSource) {
		t.Fatalf("för kort källa gav %v", err)
	}
}
