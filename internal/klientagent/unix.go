package klientagent

// Mac och Linux (ADR 0015). Logiken ligger utan byggvillkor så att den kan
// testas på Linux för båda plattformarna, med en låtsad rotkatalog och
// låtsade kommandon.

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

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Unix är System och Configurer för Mac och Linux.
type Unix struct {
	// OS är darwin eller linux.
	OS string
	// Root läggs före alla sökvägar; tom betyder /. För tester.
	Root string
	// Run kör ett kommando och ger utdata; nil betyder exec.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Has säger om ett kommando finns; nil betyder exec.LookPath.
	Has func(name string) bool
}

// Sökvägar på datorn.
const (
	// EtcDir har det som användarnas inloggningshjälp läser.
	EtcDir = "/etc/ec-klient"
	// EnvFile är utdelningar och länkar för hjälpen, läsbar för alla.
	EnvFile = EtcDir + "/miljo.json"
	// PublicCA är företagets CA, läsbar för alla.
	PublicCA = EtcDir + "/foretags-ca.crt"
	// BinPath är agentens program.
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

// writeIfChanged skriver en fil om innehållet skiljer sig, och säger om den
// skrevs.
func (u *Unix) writeIfChanged(path string, data []byte, mode os.FileMode) (bool, error) {
	full := u.p(path)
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
func (u *Unix) Report() klientapi.Report {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := klientapi.Report{Platform: u.OS}
	r.Hostname, _ = os.Hostname()
	if u.OS == klientapi.Darwin {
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
	// Bara själva namnet; macOS kan ge till exempel claes-mbp.local.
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

// SetRegistry implementerar System; Mac och Linux har inget register.
func (u *Unix) SetRegistry(v klientapi.RegistryValue) error {
	return fmt.Errorf("registervärden finns bara på Windows")
}

// KeyExists implementerar System.
func (u *Unix) KeyExists(string) bool { return false }

// Install implementerar System: .pkg med installer, .dmg genom att kopiera
// programmet till /Applications, .deb med apt-get och .rpm med dnf. Annat
// körs som ett program med argumenten.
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

// InstallSocd implementerar System. socd-agent installerar sig själv som
// tjänst (systemd eller launchd).
func (u *Unix) InstallSocd(ctx context.Context, exe, dir string, s klientapi.Socd) error {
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
func (u *Unix) Configure(ctx context.Context, in klientapi.Instructions) []error {
	var errs []error
	add := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	if in.CA != "" {
		add("företagets CA", u.trustCA(ctx, in.CA))
	}
	if in.Updates != nil {
		add("uppdateringar", u.updates(ctx, *in.Updates))
	}
	if u.OS == klientapi.Linux {
		add("Wi-Fi", u.wifi(ctx, in.Wifi))
		add("webbläsare", u.browsers(in))
	}
	if u.OS == klientapi.Darwin {
		add("chattprogrammet", u.chatMac(in.Chat))
	}
	add("utdelningar och bokmärken", u.userEnv(in))
	return errs
}

// trustCA lägger företagets CA bland systemets betrodda. På Mac gör
// install.sh och profilen det, eftersom macOS kräver att en människa
// godkänner nya rotcertifikat; agenten kontrollerar bara att den finns.
func (u *Unix) trustCA(ctx context.Context, ca string) error {
	changed, err := u.writeIfChanged(PublicCA, []byte(ca), 0o644)
	if err != nil {
		return err
	}
	if u.OS == klientapi.Darwin {
		if _, err := u.run(ctx, "security", "verify-cert", "-c", u.p(PublicCA)); err != nil {
			return errors.New("macOS litar inte på den; godkänn profilen Företagets nät i Systeminställningar")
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
		return errors.New("hittar varken update-ca-certificates eller update-ca-trust")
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

// updates ställer in automatiska systemuppdateringar.
func (u *Unix) updates(ctx context.Context, p klientapi.UpdatePolicy) error {
	if u.OS == klientapi.Darwin {
		// macOS väljer själv tiden; Hour gäller inte.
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
	timer := fmt.Sprintf("# Skapad av ec-klient (EmergencyCompany).\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* %02d:00\nRandomizedDelaySec=30m\n", p.Hour)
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
		conf := "// Skapad av ec-klient (EmergencyCompany). Ändras i klienthanteringen.\n" +
			"APT::Periodic::Update-Package-Lists \"1\";\n" +
			"APT::Periodic::Unattended-Upgrade \"" + on + "\";\n" +
			"Unattended-Upgrade::Automatic-Reboot \"false\";\n" +
			"// Alla uppdateringar, även från tredjepartsarkiv som datorn har (ADR 0021).\n" +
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
		conf := "# Skapad av ec-klient (EmergencyCompany). Ändras i klienthanteringen.\n[commands]\nupgrade_type = default\ndownload_updates = yes\napply_updates = " + yes + "\n"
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
	return errors.New("varken apt-get eller dnf finns; uppdatera datorn själv")
}

// flatpak lägger till en timer som uppdaterar Flatpak-appar på samma tid
// som systemet, om Flatpak finns (ADR 0021). Sant betyder att något ändrats.
func (u *Unix) flatpak(p klientapi.UpdatePolicy, timer string) (bool, error) {
	if !u.has("flatpak") || !p.Automatic {
		return false, nil
	}
	svc := "# Skapad av ec-klient (EmergencyCompany).\n[Unit]\nDescription=Uppdatera Flatpak-appar\nWants=network-online.target\nAfter=network-online.target\n\n" +
		"[Service]\nType=oneshot\nExecStart=flatpak update --system --noninteractive -y\n"
	tm := strings.Replace(timer, "[Timer]\nOnCalendar=\n", "[Unit]\nDescription=Uppdatera Flatpak-appar varje natt\n\n[Timer]\n", 1) + "Persistent=true\n\n[Install]\nWantedBy=timers.target\n"
	c1, err := u.writeIfChanged("/etc/systemd/system/ec-flatpak-uppdatering.service", []byte(svc), 0o644)
	if err != nil {
		return false, err
	}
	c2, err := u.writeIfChanged("/etc/systemd/system/ec-flatpak-uppdatering.timer", []byte(tm), 0o644)
	return c1 || c2, err
}

// RebootRequired implementerar RebootChecker: Debian och Ubuntu skriver
// /run/reboot-required, Fedora och RHEL svarar med needs-restarting. macOS
// startar om själv.
func (u *Unix) RebootRequired(ctx context.Context) bool {
	if u.OS != klientapi.Linux {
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

// wifi lägger in företagets Wi-Fi i NetworkManager. Lösenordet ägs av
// användaren (password-flags=1), så NetworkManager frågar efter namn och
// lösenord ur katalogen första gången.
func (u *Unix) wifi(ctx context.Context, w *klientapi.Wifi) error {
	if w == nil {
		return nil
	}
	if !u.has("nmcli") {
		return errors.New("NetworkManager saknas; anslut till " + w.SSID + " med EAP-TTLS och PAP")
	}
	conf := fmt.Sprintf(`# Skapad av ec-klient (EmergencyCompany).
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

// browsers ställer in Firefox och Chrome/Chromium: företagets CA och
// bokmärken till företagets tjänster.
func (u *Unix) browsers(in klientapi.Instructions) error {
	bookmarks := []map[string]string{{"toplevel_name": "Företaget"}}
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

// UserEnv är det inloggningshjälpen läser ur EnvFile.
type UserEnv struct {
	Shares []klientapi.Share `json:"shares,omitempty"`
	Links  []klientapi.Link  `json:"links,omitempty"`
	// Chat ställer in chattprogrammet på Linux, som saknar policyer.
	Chat *klientapi.Chat `json:"chat,omitempty"`
}

// userEnv skriver EnvFile och startar inloggningshjälpen (ec-klient
// anvandare) när någon loggar in: autostart på Linux, en LaunchAgent på Mac.
func (u *Unix) userEnv(in klientapi.Instructions) error {
	env := UserEnv{Shares: in.Shares, Links: in.Links}
	if u.OS == klientapi.Linux {
		env.Chat = in.Chat
	}
	b, _ := json.MarshalIndent(env, "", "  ")
	if _, err := u.writeIfChanged(EnvFile, b, 0o644); err != nil {
		return err
	}
	if u.OS == klientapi.Darwin {
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>se.emergencycompany.ec-klient-anvandare</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + BinPath + `</string>
		<string>anvandare</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`
		_, err := u.writeIfChanged("/Library/LaunchAgents/se.emergencycompany.ec-klient-anvandare.plist", []byte(plist), 0o644)
		return err
	}
	desktop := "[Desktop Entry]\nType=Application\nName=Företagets utdelningar och certifikat\nExec=" + BinPath + " anvandare\nNoDisplay=true\nX-GNOME-Autostart-Phase=Applications\n"
	_, err := u.writeIfChanged("/etc/xdg/autostart/ec-klient-anvandare.desktop", []byte(desktop), 0o644)
	return err
}

// User är inloggningshjälpen, som körs som användaren när den loggar in.
type User struct {
	OS   string
	Home string
	// Root läggs före EnvFile och PublicCA; för tester.
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	Has  func(name string) bool
}

// Apply lägger till utdelningarna som bokmärken (GTK på Linux, genvägar i
// mappen Filservern på Mac) och företagets CA i användarens NSS-databas,
// som Chrome på Linux använder.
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
	if h.OS == klientapi.Darwin {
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
	// GTK-bokmärken (Filer, Nautilus, Thunar med flera).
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
	// Chrome och Chromium på Linux litar på användarens NSS-databas, inte
	// systemets CA-katalog.
	if u.has("certutil") {
		if _, err := os.Stat(u.p(PublicCA)); err == nil {
			db := "sql:" + filepath.Join(h.Home, ".pki", "nssdb")
			_ = os.MkdirAll(filepath.Join(h.Home, ".pki", "nssdb"), 0o700)
			if _, err := u.run(ctx, "certutil", "-d", db, "-L", "-n", "Företagets CA"); err != nil {
				if _, err := u.run(ctx, "certutil", "-d", db, "-A", "-t", "C,,", "-n", "Företagets CA", "-i", u.p(PublicCA)); err != nil {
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
		if r == '/' || r == ':' || r < ' ' {
			return '_'
		}
		return r
	}, name)
}
