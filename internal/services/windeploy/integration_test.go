//go:build sambaintegration

package windeploy

import (
	"context"
	"net"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Körs i Samba-avbilden, se .github/workflows/samba-image.yml.
func TestSMBShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var ip string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip = n.IP.String()
		}
	}
	dir, _ := os.MkdirTemp("", "windeploy")
	media := filepath.Join(dir, "media")
	_ = os.MkdirAll(filepath.Join(media, "sources"), 0o755)
	_ = os.WriteFile(filepath.Join(media, "setup.exe"), []byte("setup"), 0o644)
	_ = os.Chmod(dir, 0o755)
	s := &SMB{Dir: filepath.Join(dir, "smb"), IP: ip, Share: media, Run: execRun}
	if err := s.Setup(ctx, "Dela-losen-1"); err != nil {
		t.Fatal(err)
	}
	// Setup ska gå att köra igen vid omstart.
	if err := s.Setup(ctx, "Dela-losen-1"); err != nil {
		t.Fatal(err)
	}
	go func() {
		err := s.Serve(ctx, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
		t.Log(err)
	}()
	for i := 0; ; i++ {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "445"), time.Second); err == nil {
			_ = c.Close()
			break
		}
		if i > 30 {
			t.Fatal("smbd startade inte")
		}
		time.Sleep(time.Second)
	}
	smb := func(user string, cmd string) (string, error) {
		out, err := exec.CommandContext(ctx, "smbclient", "//"+ip+"/windows", "-U", user, "-c", cmd).CombinedOutput()
		return string(out), err
	}
	if out, err := smb(NetBIOSName+`\installera%Dela-losen-1`, "ls"); err != nil || !strings.Contains(out, "setup.exe") {
		t.Fatalf("installera kan inte läsa utdelningen: %v\n%s", err, out)
	}
	if out, err := smb(NetBIOSName+`\installera%Dela-losen-1`, "mkdir x"); err == nil && !strings.Contains(out, "NT_STATUS_") {
		t.Fatalf("utdelningen gick att skriva i:\n%s", out)
	}
	if _, err := smb(NetBIOSName+`\installera%fel`, "ls"); err == nil {
		t.Fatal("fel lösenord godtogs")
	}
	if _, err := smb("%", "ls"); err == nil {
		t.Fatal("gäst kom in")
	}
}
