package klient

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Registry keys for Windows Update policies.
const (
	wuKey = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	auKey = wuKey + `\AU`
)

var (
	validKey  = regexp.MustCompile(`^(SOFTWARE|SYSTEM)\\[^\x00]{1,240}$`)
	validName = regexp.MustCompile(`^[^\x00\\]{0,200}$`)
	validPkg  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)
	validHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks a policy before it is saved.
func Validate(p klientapi.Policy) error {
	if p.Updates.Hour < 0 || p.Updates.Hour > 23 {
		return fmt.Errorf("the hour for updates must be 0–23")
	}
	if p.Updates.DeferFeatureDays < 0 || p.Updates.DeferFeatureDays > 365 || p.Updates.DeferQualityDays < 0 || p.Updates.DeferQualityDays > 30 {
		return fmt.Errorf("uppskjutning: funktionsuppdateringar 0–365 dagar, kvalitetsuppdateringar 0–30")
	}
	for _, r := range p.Registry {
		if err := validateValue(r); err != nil {
			return err
		}
	}
	for _, pk := range p.Packages {
		if !validPkg.MatchString(pk.Name) {
			return fmt.Errorf("invalid package name %q", pk.Name)
		}
		switch pk.Platform {
		case "", klientapi.Windows:
		case klientapi.Darwin:
			if !strings.HasSuffix(pk.Name, ".pkg") {
				return fmt.Errorf("the package %s: Mac packages must be .pkg", pk.Name)
			}
		case klientapi.Linux:
			if !strings.HasSuffix(pk.Name, ".deb") && !strings.HasSuffix(pk.Name, ".rpm") {
				return fmt.Errorf("the package %s: Linux packages must be .deb or .rpm", pk.Name)
			}
		default:
			return fmt.Errorf("the package %s: unknown platform %q (windows, darwin or linux)", pk.Name, pk.Platform)
		}
		if pk.Platform != "" && pk.Platform != klientapi.Windows && (pk.DetectKey != "" || !strings.HasPrefix(pk.DetectFile, "/")) {
			return fmt.Errorf("the package %s needs detectFile with an absolute path, for example /usr/bin/firefox", pk.Name)
		}
		if pk.DetectKey == "" && pk.DetectFile == "" {
			return fmt.Errorf("the package %s needs detectKey or detectFile, otherwise it is installed at every check-in", pk.Name)
		}
		if pk.DetectKey != "" && !validKey.MatchString(pk.DetectKey) {
			return fmt.Errorf("the package %s: invalid detectKey", pk.Name)
		}
	}
	return nil
}

func validateValue(r klientapi.RegistryValue) error {
	if !validKey.MatchString(r.Key) || !validName.MatchString(r.Name) {
		return fmt.Errorf("invalid registry value %s\\%s (only under HKLM\\SOFTWARE and HKLM\\SYSTEM)", r.Key, r.Name)
	}
	switch r.Type {
	case klientapi.DWord:
		if _, err := strconv.ParseUint(r.Value, 10, 32); err != nil {
			return fmt.Errorf("%s\\%s: dword must be a number", r.Key, r.Name)
		}
	case klientapi.String:
	default:
		return fmt.Errorf("%s\\%s: unknown type %q", r.Key, r.Name, r.Type)
	}
	return nil
}

func dword(key, name string, v int) klientapi.RegistryValue {
	return klientapi.RegistryValue{Key: key, Name: name, Type: klientapi.DWord, Value: strconv.Itoa(v)}
}

// UpdateValues turns the settings for Windows Update into the
// registry values that group policy would have set.
func UpdateValues(u klientapi.UpdatePolicy) []klientapi.RegistryValue {
	if !u.Automatic {
		// The user may choose; Windows' default applies.
		return []klientapi.RegistryValue{dword(auKey, "NoAutoUpdate", 0), dword(auKey, "AUOptions", 3)}
	}
	vals := []klientapi.RegistryValue{
		dword(auKey, "NoAutoUpdate", 0),
		dword(auKey, "AUOptions", 4), // download and install on a schedule
		dword(auKey, "ScheduledInstallDay", 0),
		dword(auKey, "ScheduledInstallTime", u.Hour),
		dword(auKey, "NoAutoRebootWithLoggedOnUsers", 1),
		// Microsoft's other programs (Office, .NET and others) via Windows
		// Update, and apps from the Microsoft Store (ADR 0021).
		dword(auKey, "AllowMUUpdateService", 1),
		dword(`SOFTWARE\Policies\Microsoft\WindowsStore`, "AutoDownload", 4),
	}
	if u.DeferFeatureDays > 0 {
		vals = append(vals, dword(wuKey, "DeferFeatureUpdates", 1), dword(wuKey, "DeferFeatureUpdatesPeriodInDays", u.DeferFeatureDays))
	}
	if u.DeferQualityDays > 0 {
		vals = append(vals, dword(wuKey, "DeferQualityUpdates", 1), dword(wuKey, "DeferQualityUpdatesPeriodInDays", u.DeferQualityDays))
	}
	return vals
}

// Instructions turns the policy into the answer to a check-in. baseURL is
// client management's address and files the packages that have been uploaded (name ->
// SHA-256).
func Instructions(p klientapi.Policy, baseURL string, files map[string]string, socd *klientapi.Socd) klientapi.Instructions {
	in := klientapi.Instructions{CheckinSeconds: 300, Socd: socd}
	if p.CheckinMinutes > 0 {
		in.CheckinSeconds = 60 * p.CheckinMinutes
	}
	in.Registry = append(UpdateValues(p.Updates), p.Registry...)
	in.Packages = packagesFor(p, klientapi.Windows, baseURL, files)
	return in
}

// UnixInstructions is the answer to a Mac or Linux computer (ADR 0015):
// the company CA, updates, Wi-Fi, shares, bookmarks and the packages
// for the platform.
func UnixInstructions(p klientapi.Policy, env klientapi.Environment, platform, ca, baseURL string, files map[string]string, socd *klientapi.Socd) klientapi.Instructions {
	in := klientapi.Instructions{CheckinSeconds: 300, Socd: socd, CA: ca, Wifi: env.Wifi, Shares: env.Shares, Links: env.Links}
	if p.CheckinMinutes > 0 {
		in.CheckinSeconds = 60 * p.CheckinMinutes
	}
	u := p.Updates
	in.Updates = &u
	in.Packages = packagesFor(p, platform, baseURL, files)
	return in
}

// packagesFor gives the packages for a platform that have been uploaded or have
// their own address.
func packagesFor(p klientapi.Policy, platform, baseURL string, files map[string]string) []klientapi.Package {
	var out []klientapi.Package
	for _, pk := range p.Packages {
		pp := pk.Platform
		if pp == "" {
			pp = klientapi.Windows
		}
		if pp != platform {
			continue
		}
		if sum, ok := files[pk.Name]; ok && pk.URL == "" {
			pk.URL = strings.TrimRight(baseURL, "/") + path.Join("/v1/paket", pk.Name)
			pk.SHA256 = sum
		}
		if pk.URL == "" || !validHash.MatchString(pk.SHA256) {
			continue // the package is not uploaded yet
		}
		out = append(out, pk)
	}
	return out
}

var (
	validHost  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	validShare = regexp.MustCompile(`^smb://[a-z0-9.-]+/[A-Za-z0-9._$ -]{1,80}$`)
	validLink  = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]+)?(/[^\s"'<>]*)?$`)
)

// ValidateEnvironment checks what the conductor says about the network. It
// ends up in configuration files and profiles on the computers, so only simple
// values are accepted.
func ValidateEnvironment(e klientapi.Environment) error {
	if w := e.Wifi; w != nil {
		if len(w.SSID) == 0 || len(w.SSID) > 32 || strings.ContainsAny(w.SSID, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("invalid name for the Wi-Fi network (1–32 characters, without quotes)")
		}
		if !validHost.MatchString(w.ServerName) {
			return fmt.Errorf("invalid name for the RADIUS server %q", w.ServerName)
		}
	}
	for _, s := range e.Shares {
		if !validShare.MatchString(s.URL) || s.Name == "" || len(s.Name) > 80 || strings.ContainsAny(s.Name, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("invalid share %q %q", s.Name, s.URL)
		}
	}
	for _, l := range e.Links {
		if !validLink.MatchString(l.URL) || l.Name == "" || len(l.Name) > 80 || strings.ContainsAny(l.Name, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("invalid link %q %q", l.Name, l.URL)
		}
	}
	return nil
}
