//go:build windows

package clientagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Windows is the real System.
type Windows struct{}

// NewSystem gives the system the agent runs on.
func NewSystem(string) System { return Windows{} }

// DefaultDir is the agent's directory.
func DefaultDir() string {
	return filepath.Join(os.Getenv("ProgramData"), "ec-klient")
}

func regString(k registry.Key, name string) string {
	v, _, _ := k.GetStringValue(name)
	return v
}

// Report implementerar System.
func (Windows) Report() clientapi.Report {
	r := clientapi.Report{}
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
			// ProductName still says Windows 10 on Windows 11.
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
func (Windows) SetRegistry(v clientapi.RegistryValue) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, v.Key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	switch v.Type {
	case clientapi.DWord:
		n, err := strconv.ParseUint(v.Value, 10, 32)
		if err != nil {
			return err
		}
		if cur, typ, err := k.GetIntegerValue(v.Name); err == nil && typ == registry.DWORD && cur == n {
			return nil
		}
		return k.SetDWordValue(v.Name, uint32(n))
	case clientapi.String:
		if cur, typ, err := k.GetStringValue(v.Name); err == nil && typ == registry.SZ && cur == v.Value {
			return nil
		}
		return k.SetStringValue(v.Name, v.Value)
	}
	return fmt.Errorf("unknown type %q", v.Type)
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

// RebootRequired implements RebootChecker: Windows Update and
// component updates waiting for a restart (ADR 0021).
func (w Windows) RebootRequired(context.Context) bool {
	return w.KeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`) ||
		w.KeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)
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
		// 3010 means that the installation succeeded but requires a restart.
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 3010 {
			return nil
		}
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// uninstallKey is where Windows lists the installed programs.
const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// productCode is what Windows Installer calls a program, which msiexec /x takes.
var productCode = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)

// msiProducts gives the product codes of the programs with exactly this name
// that Windows Installer has installed for all users.
func msiProducts(name string) ([]string, error) {
	var codes []string
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.ENUMERATE_SUB_KEYS|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		subs, err := root.ReadSubKeyNames(-1)
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		for _, code := range subs {
			if !productCode.MatchString(code) || slices.Contains(codes, code) {
				continue
			}
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey+`\`+code, registry.QUERY_VALUE|view)
			if err != nil {
				continue // removed in the meantime
			}
			msi, _, _ := k.GetIntegerValue("WindowsInstaller")
			if msi == 1 && strings.EqualFold(regString(k, "DisplayName"), name) {
				codes = append(codes, code)
			}
			_ = k.Close()
		}
	}
	return codes, nil
}

// Remove implements Remover with msiexec.
func (Windows) Remove(ctx context.Context, r clientapi.Removal) (bool, error) {
	if r.MSI == "" {
		return false, nil
	}
	codes, err := msiProducts(r.MSI)
	if err != nil {
		return false, err
	}
	for _, code := range codes {
		out, err := exec.CommandContext(ctx, "msiexec.exe", "/x", code, "/qn", "/norestart").CombinedOutput()
		if err != nil {
			// 3010 means that it was removed but requires a restart, and 1605
			// that it was not installed any more.
			var ee *exec.ExitError
			if errors.As(err, &ee) && (ee.ExitCode() == 3010 || ee.ExitCode() == 1605) {
				continue
			}
			return false, fmt.Errorf("msiexec: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return len(codes) > 0, nil
}

// Configure implements Configurer: shortcuts on everyone's desktop and in the
// Start menu.
func (Windows) Configure(_ context.Context, in clientapi.Instructions) []error {
	if len(in.Shortcuts) == 0 {
		return nil
	}
	var dirs []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_PublicDesktop, windows.FOLDERID_CommonPrograms} {
		dir, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			return []error{fmt.Errorf("shortcuts: %w", err)}
		}
		dirs = append(dirs, dir)
	}
	if err := writeShortcuts(dirs, ".url", urlFile, in.Shortcuts); err != nil {
		return []error{fmt.Errorf("shortcuts: %w", err)}
	}
	return nil
}

// SocdInstalled implementerar System.
func (Windows) SocdInstalled() bool {
	_, err := os.Stat(filepath.Join(os.Getenv("ProgramData"), "socd-agent", "agent.conf"))
	return err == nil
}

// InstallSocd implementerar System.
func (Windows) InstallSocd(ctx context.Context, exe, dir string, s clientapi.Socd) error {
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

// RunScript runs the hardening script with PowerShell (ADR 0016).
func (Windows) RunScript(ctx context.Context, file string) (string, error) {
	return runScript(ctx, file)
}

// powershell runs a script from stdin; values are passed as environment variables so
// that they are not visible on the command line.
func powershell(ctx context.Context, script string, env ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	cmd.Stdin = strings.NewReader("$ErrorActionPreference = 'Stop'\n" + script + "\n")
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// SetLocalAdmin creates or updates the administrator account (ADR 0016).
func (Windows) SetLocalAdmin(ctx context.Context, name, password string) error {
	_, err := powershell(ctx, `
$n = $env:EC_NAMN
$p = ConvertTo-SecureString $env:EC_LOSEN -AsPlainText -Force
if (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name $n -Password $p
    Enable-LocalUser -Name $n
} else {
    New-LocalUser -Name $n -Password $p -Description 'EmergencyCompany: local administrator, the password is in client management' | Out-Null
}
try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $n } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }`,
		"EC_NAMN="+name, "EC_LOSEN="+password)
	return err
}

// DisableBuiltinAdmin disables the account with RID 500.
func (Windows) DisableBuiltinAdmin(ctx context.Context) error {
	_, err := powershell(ctx, `Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' -and $_.Enabled } | Disable-LocalUser`)
	return err
}

// BitLockerRecovery adds a recovery key on the system disk if
// it is missing, without turning on encryption.
func (Windows) BitLockerRecovery(ctx context.Context) (string, string, error) {
	out, err := powershell(ctx, `
$d = $env:SystemDrive
$v = Get-BitLockerVolume -MountPoint $d
$rp = $v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -First 1
if (-not $rp) {
    $tpm = Get-Tpm
    if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) { 'INGEN-TPM'; exit 0 }
    Add-BitLockerKeyProtector -MountPoint $d -RecoveryPasswordProtector | Out-Null
    $v = Get-BitLockerVolume -MountPoint $d
    $rp = $v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -First 1
}
"$d $($rp.RecoveryPassword)"`)
	if err != nil {
		return "", "", err
	}
	if out == "INGEN-TPM" {
		return "", "", ErrNoTPM
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return "", "", fmt.Errorf("unexpected answer from Get-BitLockerVolume")
	}
	return f[0], f[1], nil
}

// EnableBitLocker turns on encryption with the TPM.
func (Windows) EnableBitLocker(ctx context.Context) (string, error) {
	out, err := powershell(ctx, `
$d = $env:SystemDrive
$v = Get-BitLockerVolume -MountPoint $d
if ($v.VolumeStatus -eq 'FullyDecrypted') {
    Enable-BitLocker -MountPoint $d -TpmProtector -EncryptionMethod XtsAes256 -UsedSpaceOnly -SkipHardwareTest | Out-Null
    $v = Get-BitLockerVolume -MountPoint $d
}
if ($v.ProtectionStatus -eq 'Off' -and $v.VolumeStatus -eq 'FullyEncrypted') { Resume-BitLocker -MountPoint $d | Out-Null }
"$($v.VolumeStatus) $($v.EncryptionPercentage)"`)
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	switch {
	case len(f) == 2 && f[0] == "FullyEncrypted":
		return "encrypted", nil
	case len(f) == 2 && f[0] == "EncryptionInProgress":
		return "encrypting (" + f[1] + " %)", nil
	default:
		return out, nil
	}
}

// InstallApps implements AppInstaller. The script finds winget itself, since
// SYSTEM does not have it on its PATH.
func (Windows) InstallApps(ctx context.Context, script, apps, result string, noUpgrade bool) error {
	args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
		"-AppsPath", apps, "-ResultPath", result, "-LogPath", filepath.Join(filepath.Dir(script), "install-apps.log"), "-MachineWide"}
	if noUpgrade {
		args = append(args, "-NoUpgrade")
	}
	out, err := exec.CommandContext(ctx, "powershell.exe", args...).CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(out))
		if len(text) > 1000 {
			text = text[len(text)-1000:]
		}
		return fmt.Errorf("%w: %s", err, text)
	}
	return nil
}
