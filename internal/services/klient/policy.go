package klient

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Registernycklar för Windows Update-policyer.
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

// Validate kontrollerar en policy innan den sparas.
func Validate(p klientapi.Policy) error {
	if p.Updates.Hour < 0 || p.Updates.Hour > 23 {
		return fmt.Errorf("klockslaget för uppdateringar ska vara 0–23")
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
			return fmt.Errorf("ogiltigt paketnamn %q", pk.Name)
		}
		switch pk.Platform {
		case "", klientapi.Windows:
		case klientapi.Darwin:
			if !strings.HasSuffix(pk.Name, ".pkg") {
				return fmt.Errorf("paketet %s: Mac-paket ska vara .pkg", pk.Name)
			}
		case klientapi.Linux:
			if !strings.HasSuffix(pk.Name, ".deb") && !strings.HasSuffix(pk.Name, ".rpm") {
				return fmt.Errorf("paketet %s: Linux-paket ska vara .deb eller .rpm", pk.Name)
			}
		default:
			return fmt.Errorf("paketet %s: okänd plattform %q (windows, darwin eller linux)", pk.Name, pk.Platform)
		}
		if pk.Platform != "" && pk.Platform != klientapi.Windows && (pk.DetectKey != "" || !strings.HasPrefix(pk.DetectFile, "/")) {
			return fmt.Errorf("paketet %s behöver detectFile med en absolut sökväg, till exempel /usr/bin/firefox", pk.Name)
		}
		if pk.DetectKey == "" && pk.DetectFile == "" {
			return fmt.Errorf("paketet %s behöver detectKey eller detectFile, annars installeras det vid varje incheckning", pk.Name)
		}
		if pk.DetectKey != "" && !validKey.MatchString(pk.DetectKey) {
			return fmt.Errorf("paketet %s: ogiltig detectKey", pk.Name)
		}
	}
	return nil
}

func validateValue(r klientapi.RegistryValue) error {
	if !validKey.MatchString(r.Key) || !validName.MatchString(r.Name) {
		return fmt.Errorf("ogiltigt registervärde %s\\%s (bara under HKLM\\SOFTWARE och HKLM\\SYSTEM)", r.Key, r.Name)
	}
	switch r.Type {
	case klientapi.DWord:
		if _, err := strconv.ParseUint(r.Value, 10, 32); err != nil {
			return fmt.Errorf("%s\\%s: dword måste vara ett tal", r.Key, r.Name)
		}
	case klientapi.String:
	default:
		return fmt.Errorf("%s\\%s: okänd typ %q", r.Key, r.Name, r.Type)
	}
	return nil
}

func dword(key, name string, v int) klientapi.RegistryValue {
	return klientapi.RegistryValue{Key: key, Name: name, Type: klientapi.DWord, Value: strconv.Itoa(v)}
}

// UpdateValues gör om inställningarna för Windows Update till de
// registervärden som grupprincipen skulle ha satt.
func UpdateValues(u klientapi.UpdatePolicy) []klientapi.RegistryValue {
	if !u.Automatic {
		// Användaren får välja själv; Windows standard gäller.
		return []klientapi.RegistryValue{dword(auKey, "NoAutoUpdate", 0), dword(auKey, "AUOptions", 3)}
	}
	vals := []klientapi.RegistryValue{
		dword(auKey, "NoAutoUpdate", 0),
		dword(auKey, "AUOptions", 4), // hämta och installera enligt schema
		dword(auKey, "ScheduledInstallDay", 0),
		dword(auKey, "ScheduledInstallTime", u.Hour),
		dword(auKey, "NoAutoRebootWithLoggedOnUsers", 1),
		// Microsofts andra program (Office, .NET med flera) via Windows
		// Update, och appar från Microsoft Store (ADR 0021).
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

// Instructions gör om policyn till svaret på en incheckning. baseURL är
// klienthanteringens adress och files paketen som laddats upp (namn ->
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

// UnixInstructions är svaret till en Mac eller Linux-dator (ADR 0015):
// företagets CA, uppdateringar, Wi-Fi, utdelningar, bokmärken och paketen
// för plattformen.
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

// packagesFor ger paketen för en plattform som laddats upp eller har en
// egen adress.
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
			continue // paketet är inte uppladdat än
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

// ValidateEnvironment kontrollerar det dirigenten berättar om nätet. Det
// hamnar i konfigurationsfiler och profiler på datorerna, så bara enkla
// värden godtas.
func ValidateEnvironment(e klientapi.Environment) error {
	if w := e.Wifi; w != nil {
		if len(w.SSID) == 0 || len(w.SSID) > 32 || strings.ContainsAny(w.SSID, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("ogiltigt namn på Wi-Fi-nätet (1–32 tecken, utan citattecken)")
		}
		if !validHost.MatchString(w.ServerName) {
			return fmt.Errorf("ogiltigt namn på RADIUS-servern %q", w.ServerName)
		}
	}
	for _, s := range e.Shares {
		if !validShare.MatchString(s.URL) || s.Name == "" || len(s.Name) > 80 || strings.ContainsAny(s.Name, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("ogiltig utdelning %q %q", s.Name, s.URL)
		}
	}
	for _, l := range e.Links {
		if !validLink.MatchString(l.URL) || l.Name == "" || len(l.Name) > 80 || strings.ContainsAny(l.Name, "\x00\n\r\"'\\<>&") {
			return fmt.Errorf("ogiltig länk %q %q", l.Name, l.URL)
		}
	}
	return nil
}
