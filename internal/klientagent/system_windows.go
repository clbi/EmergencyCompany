//go:build windows

package klientagent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Windows är System på riktigt.
type Windows struct{}

// NewSystem ger systemet agenten körs på.
func NewSystem(string) System { return Windows{} }

// DefaultDir är agentens katalog.
func DefaultDir() string {
	return filepath.Join(os.Getenv("ProgramData"), "ec-klient")
}

func regString(k registry.Key, name string) string {
	v, _, _ := k.GetStringValue(name)
	return v
}

// Report implementerar System.
func (Windows) Report() klientapi.Report {
	r := klientapi.Report{}
	r.Hostname, _ = os.Hostname()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		r.OS = regString(k, "ProductName")
		build := regString(k, "CurrentBuild")
		if n, _, err := k.GetIntegerValue("CurrentBuildNumber"); err == nil && build == "" {
			build = strconv.FormatUint(n, 10)
		}
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
			build += "." + strconv.FormatUint(ubr, 10)
		}
		if n, _ := strconv.Atoi(strings.SplitN(build, ".", 2)[0]); n >= 22000 {
			// ProductName säger fortfarande Windows 10 på Windows 11.
			r.OS = strings.Replace(r.OS, "Windows 10", "Windows 11", 1)
		}
		r.OSVersion = strings.TrimSpace(regString(k, "DisplayVersion") + " (" + build + ")")
		_ = k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE); err == nil {
		r.Domain = regString(k, "Domain")
		_ = k.Close()
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				r.Addresses = append(r.Addresses, n.IP.String())
			}
		}
	}
	return r
}

// SetRegistry implementerar System.
func (Windows) SetRegistry(v klientapi.RegistryValue) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, v.Key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	switch v.Type {
	case klientapi.DWord:
		n, err := strconv.ParseUint(v.Value, 10, 32)
		if err != nil {
			return err
		}
		if cur, typ, err := k.GetIntegerValue(v.Name); err == nil && typ == registry.DWORD && cur == n {
			return nil
		}
		return k.SetDWordValue(v.Name, uint32(n))
	case klientapi.String:
		if cur, typ, err := k.GetStringValue(v.Name); err == nil && typ == registry.SZ && cur == v.Value {
			return nil
		}
		return k.SetStringValue(v.Name, v.Value)
	}
	return fmt.Errorf("okänd typ %q", v.Type)
}

// KeyExists implementerar System.
func (Windows) KeyExists(key string) bool {
	for _, access := range []uint32{registry.QUERY_VALUE | registry.WOW64_64KEY, registry.QUERY_VALUE | registry.WOW64_32KEY} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, access); err == nil {
			_ = k.Close()
			return true
		}
	}
	return false
}

// Install implementerar System.
func (Windows) Install(ctx context.Context, file string, args []string) error {
	var cmd *exec.Cmd
	if strings.EqualFold(filepath.Ext(file), ".msi") {
		cmd = exec.CommandContext(ctx, "msiexec.exe", append([]string{"/i", file, "/qn", "/norestart"}, args...)...)
	} else {
		cmd = exec.CommandContext(ctx, file, args...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		// 3010 betyder att installationen lyckades men kräver omstart.
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 3010 {
			return nil
		}
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SocdInstalled implementerar System.
func (Windows) SocdInstalled() bool {
	_, err := os.Stat(filepath.Join(os.Getenv("ProgramData"), "socd-agent", "agent.conf"))
	return err == nil
}

// InstallSocd implementerar System.
func (Windows) InstallSocd(ctx context.Context, exe, dir string, s klientapi.Socd) error {
	args := []string{"install", "-server", s.Server,
		"-ca", filepath.Join(dir, "ca.crt"), "-cert", filepath.Join(dir, "client.crt"), "-key", filepath.Join(dir, "client.key")}
	if s.ServerName != "" {
		args = append(args, "-server-name", s.ServerName)
	}
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunScript kör härdningsskriptet med PowerShell (ADR 0016).
func (Windows) RunScript(ctx context.Context, file string) (string, error) {
	return runScript(ctx, file)
}
