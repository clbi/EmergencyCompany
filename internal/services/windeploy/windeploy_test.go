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
	s := &SMB{Dir: "/data/smb", IP: "10.20.0.16", Share: "/media"}
	c := s.Config()
	for _, want := range []string{"interfaces = 10.20.0.16", "read only = yes", "valid users = installera", "path = /media", "map to guest = never"} {
		if !strings.Contains(c, want) {
			t.Errorf("smb.conf is missing %q", want)
		}
	}
}
