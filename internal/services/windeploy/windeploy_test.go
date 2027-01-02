package windeploy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pin/tftp/v3"

	"github.com/clbi/emergencycompany/internal/ubuntuautoinstall"
	"github.com/clbi/emergencycompany/internal/winunattend"
)

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	media := filepath.Join(dir, "media")
	for _, p := range []string{"Boot/BCD", "boot/boot.sdi", "sources/boot.wim", "sources/install.wim", "setup.exe"} {
		_ = os.MkdirAll(filepath.Join(media, filepath.Dir(p)), 0o755)
		_ = os.WriteFile(filepath.Join(media, p), []byte(p), 0o644)
	}
	m, err := OpenMachines(filepath.Join(dir, "datorer.json"), "PC-")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{IP: "10.20.0.16", MediaDir: media, Unattend: winunattend.Options{Organization: "Exempel", AdminPassword: "Admin-1",
		Join: winunattend.SambaAD, Domain: "ad.exempel.se", JoinUser: "ec-join", JoinPassword: "Join-1"}}
	if err := cfg.defaults(); err != nil {
		t.Fatal(err)
	}
	return &Server{Cfg: cfg, Machines: m, SharePassword: "Dela-1"}, dir
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}

func TestHTTP(t *testing.T) {
	s, dir := testServer(t)
	h := s.Handler()
	if code, body := get(t, h, "/boot.ipxe"); code != 200 || !strings.Contains(body, "http://10.20.0.16/svar/${net0/mac}") || !strings.Contains(body, "kernel http://10.20.0.16/wimboot") {
		t.Fatalf("boot.ipxe: %d\n%s", code, body)
	}
	if _, body := get(t, h, "/winpe/installera.cmd"); !strings.Contains(body, `net use Z: \\10.20.0.16\windows "Dela-1" /user:DEPLOY\installera`) || !strings.Contains(body, "\r\n") {
		t.Fatalf("installera.cmd:\n%s", body)
	}
	_, a1 := get(t, h, "/svar/52:54:00:aa:bb:01")
	_, a2 := get(t, h, "/svar/52:54:00:aa:bb:02")
	_, a1b := get(t, h, "/svar/52:54:00:AA:BB:01")
	if !strings.Contains(a1, "<ComputerName>PC-0001</ComputerName>") || !strings.Contains(a2, "PC-0002") || !strings.Contains(a1b, "PC-0001") {
		t.Fatalf("datornamn:\n%s\n%s", a1, a2)
	}
	if code, _ := get(t, h, "/svar/inte-en-mac"); code != 400 {
		t.Fatalf("invalid MAC: %d", code)
	}
	// The media: case-insensitive, but only the boot files.
	if code, body := get(t, h, "/media/boot/bcd"); code != 200 || body != "Boot/BCD" {
		t.Fatalf("bcd: %d %q", code, body)
	}
	for _, p := range []string{"/media/sources/install.wim", "/media/setup.exe", "/media/boot/../../datorer.json"} {
		if code, _ := get(t, h, p); code == 200 {
			t.Errorf("%s: %d", p, code)
		}
	}
	// The names survive a restart.
	m2, _ := OpenMachines(filepath.Join(dir, "datorer.json"), "PC-")
	if n, _ := m2.Name("52:54:00:aa:bb:02"); n != "PC-0002" {
		t.Fatalf("after restart: %s", n)
	}
}

func TestUbuntu(t *testing.T) {
	s, dir := testServer(t)
	if _, body := get(t, s.Handler(), "/boot.ipxe"); strings.Contains(body, "menu") || strings.Contains(body, "Ubuntu") || !strings.HasPrefix(body, "#!ipxe\n") {
		t.Fatalf("only Windows:\n%s", body)
	}
	for _, p := range []string{"/ubuntu/casper/vmlinuz", "/ubuntu-svar/52:54:00:aa:bb:01/user-data"} {
		if code, _ := get(t, s.Handler(), p); code != 404 {
			t.Errorf("%s without Ubuntu: %d", p, code)
		}
	}

	s.Cfg.UbuntuDir = filepath.Join(dir, "ubuntu")
	_ = os.MkdirAll(filepath.Join(s.Cfg.UbuntuDir, "casper"), 0o755)
	for _, f := range []string{"vmlinuz", "initrd", "minimal.squashfs"} {
		_ = os.WriteFile(filepath.Join(s.Cfg.UbuntuDir, "casper", f), []byte(f), 0o644)
	}
	s.Cfg.Ubuntu = ubuntuautoinstall.Options{AdminPassword: "Admin-2", ClientsURL: "https://clients.exempel.se",
		CompanyCA: "-----BEGIN CERTIFICATE-----\nMTIz\n-----END CERTIFICATE-----\n"}
	h := s.Handler()
	// With both, the computer asks, and does not erase the disk without an answer.
	_, body := get(t, h, "/boot.ipxe")
	for _, want := range []string{"choose --default disk --timeout", ":windows\n", ":ubuntu\n", "nfsroot=//10.20.0.16/ubuntu ",
		"NFSOPTS=-ousername=installera,password=Dela-1,ro ", " network-config=disabled ", "ds=nocloud;s=http://10.20.0.16/ubuntu-svar/${netX/mac}/ "} {
		if !strings.Contains(body, want) {
			t.Errorf("boot.ipxe is missing %q:\n%s", want, body)
		}
	}
	if code, b := get(t, h, "/ubuntu/casper/vmlinuz"); code != 200 || b != "vmlinuz" {
		t.Errorf("vmlinuz: %d %q", code, b)
	}
	if code, _ := get(t, h, "/ubuntu/casper/minimal.squashfs"); code != 404 {
		t.Errorf("minimal.squashfs: %d", code)
	}
	const answers = "/ubuntu-svar/52:54:00:AA:BB:01/"
	if code, b := get(t, h, answers+"user-data"); code != 200 || !strings.Contains(b, "hostname: PC-0001") || strings.Contains(b, "Admin-2") {
		t.Errorf("user-data: %d\n%s", code, b)
	}
	if code, b := get(t, h, answers+"meta-data"); code != 200 || b != "instance-id: 52-54-00-aa-bb-01\n" {
		t.Errorf("meta-data: %d %q", code, b)
	}
	if code, b := get(t, h, answers+"vendor-data"); code != 200 || b != "" {
		t.Errorf("vendor-data: %d %q", code, b)
	}
	if code, _ := get(t, h, "/ubuntu-svar/x/user-data"); code != 400 {
		t.Errorf("invalid MAC: %d", code)
	}

	s.Cfg.MediaDir = ""
	if _, body := get(t, h, "/boot.ipxe"); strings.Contains(body, "menu") || strings.Contains(body, "wimboot") {
		t.Errorf("only Ubuntu:\n%s", body)
	}
	if code, _ := get(t, h, "/media/boot/bcd"); code != 404 {
		t.Errorf("the Windows media without Windows: %d", code)
	}
}

func TestTFTP(t *testing.T) {
	dir := t.TempDir()
	efi := bytes.Repeat([]byte("ipxe"), 100000)
	_ = os.WriteFile(filepath.Join(dir, "ipxe.efi"), efi, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "hemlig"), []byte("x"), 0o644)
	srv := tftp.NewServer(TFTPHandler(dir, nil2()), nil)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(conn) }()
	defer srv.Shutdown()
	c, err := tftp.NewClient(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetTimeout(2 * time.Second)
	c.SetBlockSize(1468)
	wt, err := c.Receive("ipxe.efi", "octet")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := wt.WriteTo(&buf); err != nil || !bytes.Equal(buf.Bytes(), efi) {
		t.Fatalf("ipxe.efi: %v, %d byte", err, buf.Len())
	}
	if wt, err := c.Receive("hemlig", "octet"); err == nil {
		if _, err := wt.WriteTo(io.Discard); err == nil {
			t.Fatal("files other than iPXE were served")
		}
	}
}

func TestSMBConfig(t *testing.T) {
	s := &SMB{Dir: "/data/smb", IP: "10.20.0.16", Shares: map[string]string{"windows": "/media", "ubuntu": "/ubuntu"}}
	c := s.Config()
	for _, want := range []string{"interfaces = 10.20.0.16", "read only = yes", "valid users = installera", "[windows]\n\tpath = /media", "[ubuntu]\n\tpath = /ubuntu", "map to guest = never"} {
		if !strings.Contains(c, want) {
			t.Errorf("smb.conf is missing %q", want)
		}
	}
}
