package clientagent

// Mac and Linux (ADR 0015). The logic has no build constraints so that it can
// be tested on Linux for both platforms, with a pretend root directory and
// pretend commands.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// Unix is System and Configurer for Mac and Linux.
type Unix struct {
	// OS is darwin or linux.
	OS string
	// Root is put before all paths; empty means /. For tests.
	Root string
	// Run runs a command and gives the output; nil means exec.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Has says whether a command exists; nil means exec.LookPath.
	Has func(name string) bool
}

// Paths on the computer.
const (
	// EtcDir has what the users' sign-in helper reads.
	EtcDir = "/etc/ec-klient"
	// EnvFile is shares and links for the helper, readable by everyone.
	EnvFile = EtcDir + "/miljo.json"
	// PublicCA is the company CA, readable by everyone.
	PublicCA = EtcDir + "/foretags-ca.crt"
	// BinPath is the agent's program.
	BinPath = "/usr/local/bin/ec-klient"
)

func (u *Unix) p(path string) string { return filepath.Join(u.Root, path) }

func (u *Unix) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if u.Run != nil {
		return u.Run(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (u *Unix) has(name string) bool {
	if u.Has != nil {
		return u.Has(name)
	}
	_, err := exec.LookPath(name)
	return err == nil
}

// writeIfChanged writes a file if the content differs, and says whether it
// was written.
func (u *Unix) writeIfChanged(path string, data []byte, mode os.FileMode) (bool, error) {
	return writeFileIfChanged(u.p(path), data, mode)
}

func writeFileIfChanged(full string, data []byte, mode os.FileMode) (bool, error) {
	if old, err := os.ReadFile(full); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return false, err
	}
	tmp := full + ".ec-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, full)
}

// Report implementerar System.
func (u *Unix) Report() clientapi.Report {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := clientapi.Report{Platform: u.OS}
	r.Hostname, _ = os.Hostname()
	if u.OS == clientapi.Darwin {
		if out, err := u.run(ctx, "scutil", "--get", "LocalHostName"); err == nil && strings.TrimSpace(string(out)) != "" {
			r.Hostname = strings.TrimSpace(string(out))
		}
		name, _ := u.run(ctx, "sw_vers", "-productName")
		ver, _ := u.run(ctx, "sw_vers", "-productVersion")
		build, _ := u.run(ctx, "sw_vers", "-buildVersion")
		r.OS = strings.TrimSpace(string(name) + " " + string(ver))
		r.OSVersion = strings.TrimSpace(string(ver))
		if b := strings.TrimSpace(string(build)); b != "" {
			r.OSVersion += " (" + b + ")"
		}
		if out, err := u.run(ctx, "sysctl", "-n", "kern.boottime"); err == nil {
			if m := regexp.MustCompile(`sec = (\d+)`).FindSubmatch(out); m != nil {
				if sec, err := strconv.ParseInt(string(m[1]), 10, 64); err == nil {
					r.Booted = time.Unix(sec, 0).UTC()
				}
			}
		}
	} else {
		osr := parseOSRelease(u.p("/etc/os-release"))
		r.OS = osr["PRETTY_NAME"]
		if r.OS == "" {
			r.OS = "Linux"
		}
		r.OSVersion = osr["VERSION_ID"]
		r.PackageFormat = u.packageFormat()
		if b, err := os.ReadFile(u.p("/proc/uptime")); err == nil {
			if f := strings.Fields(string(b)); len(f) > 0 {
				if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
					r.Booted = time.Now().Add(-time.Duration(sec) * time.Second).UTC().Truncate(time.Second)
				}
			}
		}
	}
	// Just the name itself; macOS can give for example claes-mbp.local.
	r.Hostname, _, _ = strings.Cut(r.Hostname, ".")
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				r.Addresses = append(r.Addresses, ipn.IP.String())
			}
		}
	}
	return r
}

func parseOSRelease(path string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

// SetRegistry implements System; Mac and Linux have no registry.
func (u *Unix) SetRegistry(v clientapi.RegistryValue) error {
	return fmt.Errorf("registry values exist only on Windows")
}

// KeyExists implementerar System.
func (u *Unix) KeyExists(string) bool { return false }

// Install implements System: .pkg with installer, .dmg by copying
// the program to /Applications, .deb with apt-get and .rpm with dnf. Others
// run as a program with the arguments.
func (u *Unix) Install(ctx context.Context, file string, args []string) error {
	var err error
	switch strings.ToLower(filepath.Ext(file)) {
	case ".pkg":
		_, err = u.run(ctx, "installer", "-pkg", file, "-target", "/")
	case ".dmg":
		err = u.installDMG(ctx, file)
	case ".deb":
		_, err = u.run(ctx, "apt-get", "install", "-y", "--no-install-recommends", file)
	case ".rpm":
		_, err = u.run(ctx, "dnf", "install", "-y", file)
	default:
		if err = os.Chmod(file, 0o700); err == nil {
			_, err = u.run(ctx, file, args...)
		}
	}
	return err
}

// SocdInstalled implementerar System.
func (u *Unix) SocdInstalled() bool {
	_, err := os.Stat(u.p("/etc/socd-agent/agent.conf"))
	return err == nil
}

// InstallSocd implements System. socd-agent installs itself as a
// service (systemd or launchd).
func (u *Unix) InstallSocd(ctx context.Context, exe, dir string, s clientapi.Socd) error {
	if err := os.Chmod(exe, 0o755); err != nil {
		return err
	}
	args := []string{"install", "-server", s.Server,
		"-ca", filepath.Join(dir, "ca.crt"), "-cert", filepath.Join(dir, "client.crt"), "-key", filepath.Join(dir, "client.key")}
	if s.ServerName != "" {
		args = append(args, "-server-name", s.ServerName)
	}
	_, err := u.run(ctx, exe, args...)
	return err
}

// Configure implementerar Configurer.
func (u *Unix) Configure(ctx context.Context, in clientapi.Instructions) []error {
	var errs []error
	add := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	if in.CA != "" {
		add("the company CA", u.trustCA(ctx, in.CA))
	}
	if in.Updates != nil {
		add("uppdateringar", u.updates(ctx, *in.Updates))
	}
	if u.OS == clientapi.Linux {
		add("Wi-Fi", u.wifi(ctx, in.Wifi))
		add("browsers", u.browsers(in))
	}
	if u.OS == clientapi.Darwin {
		add("chattprogrammet", u.chatMac(in.Chat))
		add("shortcuts", writeShortcuts([]string{u.p("/Applications")}, ".webloc", weblocFile, in.Shortcuts))
	}
	add("shares and bookmarks", u.userEnv(in))
	return errs
}

// trustCA adds the company CA to the system's trusted ones. On Mac
// install.sh and the profile do it, since macOS requires a human to
// approve new root certificates; the agent only checks that it is there.
func (u *Unix) trustCA(ctx context.Context, ca string) error {
	changed, err := u.writeIfChanged(PublicCA, []byte(ca), 0o644)
	if err != nil {
		return err
	}
	if u.OS == clientapi.Darwin {
		if _, err := u.run(ctx, "security", "verify-cert", "-c", u.p(PublicCA)); err != nil {
			return errors.New("macOS does not trust it; approve the profile Company network in System Settings")
		}
		return nil
	}
	var dst, cmd string
	var args []string
	switch {
	case u.has("update-ca-certificates"):
		dst, cmd = "/usr/local/share/ca-certificates/ec-foretags-ca.crt", "update-ca-certificates"
	case u.has("update-ca-trust"):
		dst, cmd, args = "/etc/pki/ca-trust/source/anchors/ec-foretags-ca.crt", "update-ca-trust", []string{"extract"}
	default:
		return errors.New("found neither update-ca-certificates nor update-ca-trust")
	}
	c2, err := u.writeIfChanged(dst, []byte(ca), 0o644)
	if err != nil {
		return err
	}
	if changed || c2 {
		_, err = u.run(ctx, cmd, args...)
	}
	return err
}

// updates configures automatic system updates.
func (u *Unix) updates(ctx context.Context, p clientapi.UpdatePolicy) error {
	if u.OS == clientapi.Darwin {
		// macOS chooses the time itself; Hour does not apply.
		for _, kv := range []struct {
			domain, key string
			on          bool
		}{
			{"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled", true},
			{"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload", true},
			{"/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall", true},
			{"/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall", true},
			{"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates", p.Automatic},
			{"/Library/Preferences/com.apple.commerce", "AutoUpdate", p.Automatic},
		} {
			if _, err := u.run(ctx, "defaults", "write", kv.domain, kv.key, "-bool", strconv.FormatBool(kv.on)); err != nil {
				return err
			}
		}
		return nil
	}
	timer := fmt.Sprintf("# Created by ec-klient (EmergencyCompany).\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* %02d:00\nRandomizedDelaySec=30m\n", p.Hour)
	on := "0"
	if p.Automatic {
		on = "1"
	}
	switch {
	case u.has("apt-get"):
		if p.Automatic && !u.has("unattended-upgrade") {
			if _, err := u.run(ctx, "apt-get", "install", "-y", "unattended-upgrades"); err != nil {
				return err
			}
		}
		conf := "// Created by ec-klient (EmergencyCompany). Changed in client management.\n" +
			"APT::Periodic::Update-Package-Lists \"1\";\n" +
			"APT::Periodic::Unattended-Upgrade \"" + on + "\";\n" +
			"Unattended-Upgrade::Automatic-Reboot \"false\";\n" +
			"// All updates, also from third-party repositories the computer has (ADR 0021).\n" +
			"Unattended-Upgrade::Origins-Pattern { \"origin=*\"; };\n"
		c1, err := u.writeIfChanged("/etc/apt/apt.conf.d/52ec-uppdateringar", []byte(conf), 0o644)
		if err != nil {
			return err
		}
		c2, err := u.writeIfChanged("/etc/systemd/system/apt-daily-upgrade.timer.d/ec-klient.conf", []byte(timer), 0o644)
		if err != nil {
			return err
		}
		c3, err := u.flatpak(p, timer)
		if err != nil {
			return err
		}
		if c1 || c2 || c3 {
			_, err = u.run(ctx, "systemctl", "daemon-reload")
		}
		if err == nil && c3 && p.Automatic {
			_, err = u.run(ctx, "systemctl", "enable", "--now", "ec-flatpak-uppdatering.timer")
		}
		return err
	case u.has("dnf"):
		if p.Automatic && !u.has("dnf-automatic") {
			if _, err := u.run(ctx, "dnf", "install", "-y", "dnf-automatic"); err != nil {
				return err
			}
		}
		yes := map[bool]string{true: "yes", false: "no"}[p.Automatic]
		conf := "# Created by ec-klient (EmergencyCompany). Changed in client management.\n[commands]\nupgrade_type = default\ndownload_updates = yes\napply_updates = " + yes + "\n"
		c1, err := u.writeIfChanged("/etc/dnf/automatic.conf", []byte(conf), 0o644)
		if err != nil {
			return err
		}
		c2, err := u.writeIfChanged("/etc/systemd/system/dnf-automatic.timer.d/ec-klient.conf", []byte(timer), 0o644)
		if err != nil {
			return err
		}
		c3, err := u.flatpak(p, timer)
		if err != nil {
			return err
		}
		if c1 || c2 || c3 {
			if _, err := u.run(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
			_, err = u.run(ctx, "systemctl", "enable", "--now", "dnf-automatic.timer")
			if err == nil && c3 && p.Automatic {
				_, err = u.run(ctx, "systemctl", "enable", "--now", "ec-flatpak-uppdatering.timer")
			}
		}
		return err
	}
	return errors.New("neither apt-get nor dnf exists; update the computer yourself")
}

// flatpak adds a timer that updates Flatpak apps at the same time
// as the system, if Flatpak exists (ADR 0021). True means that something changed.
func (u *Unix) flatpak(p clientapi.UpdatePolicy, timer string) (bool, error) {
	if !u.has("flatpak") || !p.Automatic {
		return false, nil
	}
	svc := "# Created by ec-klient (EmergencyCompany).\n[Unit]\nDescription=Update Flatpak apps\nWants=network-online.target\nAfter=network-online.target\n\n" +
		"[Service]\nType=oneshot\nExecStart=flatpak update --system --noninteractive -y\n"
	tm := strings.Replace(timer, "[Timer]\nOnCalendar=\n", "[Unit]\nDescription=Update Flatpak apps every night\n\n[Timer]\n", 1) + "Persistent=true\n\n[Install]\nWantedBy=timers.target\n"
	c1, err := u.writeIfChanged("/etc/systemd/system/ec-flatpak-uppdatering.service", []byte(svc), 0o644)
	if err != nil {
		return false, err
	}
	c2, err := u.writeIfChanged("/etc/systemd/system/ec-flatpak-uppdatering.timer", []byte(tm), 0o644)
	return c1 || c2, err
}

// RebootRequired implements RebootChecker: Debian and Ubuntu write
// /run/reboot-required, Fedora and RHEL answer with needs-restarting. macOS
// restarts by itself.
func (u *Unix) RebootRequired(ctx context.Context) bool {
	if u.OS != clientapi.Linux {
		return false
	}
	if _, err := os.Stat(u.p("/run/reboot-required")); err == nil {
		return true
	}
	if u.has("needs-restarting") {
		out, err := u.run(ctx, "needs-restarting", "-r")
		return err != nil && strings.Contains(string(out)+err.Error(), "Reboot is required")
	}
	return false
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// wifi adds the company Wi-Fi to NetworkManager. The password is owned by
// the user (password-flags=1), so NetworkManager asks for the name and
// password from the directory the first time.
func (u *Unix) wifi(ctx context.Context, w *clientapi.Wifi) error {
	if w == nil {
		return nil
	}
	if !u.has("nmcli") {
		return errors.New("NetworkManager is missing; connect to " + w.SSID + " with EAP-TTLS and PAP")
	}
	conf := fmt.Sprintf(`# Created by ec-klient (EmergencyCompany).
[connection]
id=%[1]s
uuid=%[2]s
type=wifi
autoconnect=true

[wifi]
mode=infrastructure
ssid=%[1]s

[wifi-security]
key-mgmt=wpa-eap

[802-1x]
eap=ttls;
phase2-auth=pap
ca-cert=%[3]s
domain-suffix-match=%[4]s
password-flags=1

[ipv4]
method=auto

[ipv6]
method=auto
`, w.SSID, nmUUID(w.SSID), PublicCA, w.ServerName)
	name := "/etc/NetworkManager/system-connections/ec-" + unsafeName.ReplaceAllString(w.SSID, "_") + ".nmconnection"
	changed, err := u.writeIfChanged(name, []byte(conf), 0o600)
	if err != nil || !changed {
		return err
	}
	_, err = u.run(ctx, "nmcli", "connection", "reload")
	return err
}

func nmUUID(ssid string) string {
	sum := sha256.Sum256([]byte("ec-wifi:" + ssid))
	b := []byte(hex.EncodeToString(sum[:16]))
	return fmt.Sprintf("%s-%s-%s-%s-%s", b[0:8], b[8:12], b[12:16], b[16:20], b[20:32])
}

// browsers configures Firefox and Chrome/Chromium: the company CA and
// bookmarks to the company's services.
func (u *Unix) browsers(in clientapi.Instructions) error {
	bookmarks := []map[string]string{{"toplevel_name": "Company"}}
	for _, l := range in.Links {
		bookmarks = append(bookmarks, map[string]string{"name": l.Name, "url": l.URL})
	}
	ff := map[string]any{"policies": map[string]any{
		"Certificates":     map[string]any{"ImportEnterpriseRoots": true, "Install": []string{PublicCA}},
		"ManagedBookmarks": bookmarks,
	}}
	b, _ := json.MarshalIndent(ff, "", "  ")
	if _, err := u.writeIfChanged("/etc/firefox/policies/policies.json", b, 0o644); err != nil {
		return err
	}
	if len(in.Links) == 0 {
		return nil
	}
	cb, _ := json.MarshalIndent(map[string]any{"ManagedBookmarks": bookmarks}, "", "  ")
	for _, dir := range []string{"/etc/opt/chrome/policies/managed", "/etc/chromium/policies/managed"} {
		if _, err := u.writeIfChanged(dir+"/emergencycompany.json", cb, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// UserEnv is what the sign-in helper reads from EnvFile.
type UserEnv struct {
	Shares []clientapi.Share `json:"shares,omitempty"`
	Links  []clientapi.Link  `json:"links,omitempty"`
	// Chat configures the chat program on Linux, which lacks policies.
	Chat *clientapi.Chat `json:"chat,omitempty"`
}

// userEnv writes EnvFile and starts the sign-in helper (ec-klient
// anvandare) when someone signs in: autostart on Linux, a LaunchAgent on Mac.
func (u *Unix) userEnv(in clientapi.Instructions) error {
	env := UserEnv{Shares: in.Shares, Links: in.Links}
	if u.OS == clientapi.Linux {
		env.Chat = in.Chat
	}
	b, _ := json.MarshalIndent(env, "", "  ")
	if _, err := u.writeIfChanged(EnvFile, b, 0o644); err != nil {
		return err
	}
	if u.OS == clientapi.Darwin {
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>se.emergencycompany.ec-klient-anvandare</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + BinPath + `</string>
		<string>user</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`
		_, err := u.writeIfChanged("/Library/LaunchAgents/se.emergencycompany.ec-klient-anvandare.plist", []byte(plist), 0o644)
		return err
	}
	desktop := "[Desktop Entry]\nType=Application\nName=Company shares and certificates\nExec=" + BinPath + " user\nNoDisplay=true\nX-GNOME-Autostart-Phase=Applications\n"
	_, err := u.writeIfChanged("/etc/xdg/autostart/ec-klient-anvandare.desktop", []byte(desktop), 0o644)
	return err
}

// User is the sign-in helper, which runs as the user when they sign in.
type User struct {
	OS   string
	Home string
	// Root is put before EnvFile and PublicCA; for tests.
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	Has  func(name string) bool
}

// Apply adds the shares as bookmarks (GTK on Linux, shortcuts in
// the folder Filservern on Mac) and the company CA to the user's NSS database,
// which Chrome on Linux uses.
func (h *User) Apply(ctx context.Context) error {
	u := &Unix{OS: h.OS, Root: h.Root, Run: h.Run, Has: h.Has}
	b, err := os.ReadFile(u.p(EnvFile))
	if err != nil {
		return err
	}
	var env UserEnv
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	if h.OS == clientapi.Darwin {
		dir := filepath.Join(h.Home, "Filservern")
		if len(env.Shares) > 0 {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		for _, s := range env.Shares {
			loc := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>URL</key>
	<string>` + s.URL + `</string>
</dict>
</plist>
`
			if err := os.WriteFile(filepath.Join(dir, unsafeFile(s.Name)+".inetloc"), []byte(loc), 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	// GTK bookmarks (Files, Nautilus, Thunar and others).
	bm := filepath.Join(h.Home, ".config", "gtk-3.0", "bookmarks")
	old, _ := os.ReadFile(bm)
	have := map[string]bool{}
	for _, line := range strings.Split(string(old), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			have[f[0]] = true
		}
	}
	var add strings.Builder
	for _, s := range env.Shares {
		if !have[s.URL] {
			fmt.Fprintf(&add, "%s %s\n", s.URL, s.Name)
		}
	}
	if add.Len() > 0 {
		if err := os.MkdirAll(filepath.Dir(bm), 0o700); err != nil {
			return err
		}
		if len(old) > 0 && !bytes.HasSuffix(old, []byte("\n")) {
			old = append(old, '\n')
		}
		if err := os.WriteFile(bm, append(old, add.String()...), 0o644); err != nil {
			return err
		}
	}
	// Chrome and Chromium on Linux trust the user's NSS database, not
	// the system's CA directory.
	if u.has("certutil") {
		if _, err := os.Stat(u.p(PublicCA)); err == nil {
			db := "sql:" + filepath.Join(h.Home, ".pki", "nssdb")
			_ = os.MkdirAll(filepath.Join(h.Home, ".pki", "nssdb"), 0o700)
			if _, err := u.run(ctx, "certutil", "-d", db, "-L", "-n", "Company CA"); err != nil {
				if _, err := u.run(ctx, "certutil", "-d", db, "-A", "-t", "C,,", "-n", "Company CA", "-i", u.p(PublicCA)); err != nil {
					return err
				}
			}
		}
	}
	if env.Chat != nil {
		if err := chatUserConfig(filepath.Join(h.Home, ".config", "Mattermost", "config.json"), *env.Chat); err != nil {
			return fmt.Errorf("chattprogrammet: %w", err)
		}
	}
	return nil
}

func unsafeFile(name string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) || r < ' ' {
			return '_'
		}
		return r
	}, name)
}
