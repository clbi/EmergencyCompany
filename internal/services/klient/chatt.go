package klient

// Chattprogrammet (Mattermost Desktop) på alla datorer: Windows, Mac och
// Linux. Installationsfilerna följer med på USB-minnet (make klienter),
// låsta med kontrollsumma, och agenten installerar om dem när de byts ut.

import (
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// Chattprogrammets installationsfiler bland de inbyggda filerna. MSI:n
// ligger i BuiltinDir, resten i UnixDir.
const (
	ChatMSI = "mattermost-windows-amd64.msi"
	ChatDMG = "mattermost-darwin-universal.dmg"
)

// Var chattprogrammet hamnar, så att agenten ser att det är installerat.
const (
	ChatExeWindows = `C:\Program Files\Mattermost\Mattermost.exe`
	ChatAppMac     = "/Applications/Mattermost.app"
	ChatBinLinux   = "/opt/Mattermost/com.Mattermost.Desktop"
)

// Chattprogrammets inställningar i Windows (samma som Mattermosts GPO).
const chatPolicyKey = `SOFTWARE\Policies\Mattermost`

// ChatFile är chattprogrammets installationsfil för en plattform, eller ""
// om det inte finns något för den. format är deb eller rpm på Linux.
func ChatFile(platform, arch, format string) string {
	switch platform {
	case klientapi.Windows:
		if arch == "" || arch == "amd64" {
			return ChatMSI
		}
	case klientapi.Darwin:
		return ChatDMG
	case klientapi.Linux:
		if format != "rpm" {
			format = "deb"
		}
		if arch == "amd64" || arch == "arm64" {
			return "mattermost-linux-" + arch + "." + format
		}
	}
	return ""
}

// isChatFile säger om name är någon av chattprogrammets filer.
func isChatFile(name string) bool {
	for _, p := range [][3]string{{klientapi.Windows, "amd64", ""}, {klientapi.Darwin, "arm64", ""},
		{klientapi.Linux, "amd64", "deb"}, {klientapi.Linux, "arm64", "deb"}, {klientapi.Linux, "amd64", "rpm"}, {klientapi.Linux, "arm64", "rpm"}} {
		if name == ChatFile(p[0], p[1], p[2]) {
			return true
		}
	}
	return false
}

func (s *Server) chatPath(name string) string {
	if name == ChatMSI {
		return filepath.Join(s.BuiltinDir, name)
	}
	return filepath.Join(s.UnixDir, name)
}

// chatPackage är chattprogrammet som paket för datorn, eller nil om chatten
// inte finns eller filen saknas.
func (s *Server) chatPackage(rep klientapi.Report) *klientapi.Package {
	if s.Chat == nil {
		return nil
	}
	platform := klientapi.PlatformOf(rep)
	name := ChatFile(platform, rep.Arch, rep.PackageFormat)
	// En äldre agent på Mac skulle försöka köra skivavbilden som ett program.
	if name == "" || (platform == klientapi.Darwin && !rep.PackageUpgrade) {
		return nil
	}
	sum, err := s.fileHash(s.chatPath(name))
	if err != nil {
		return nil
	}
	p := &klientapi.Package{Name: name, Platform: platform, SHA256: sum, Upgrade: true,
		URL: strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + name}
	switch platform {
	case klientapi.Windows:
		p.DetectFile = ChatExeWindows
	case klientapi.Darwin:
		p.DetectFile = ChatAppMac
	default:
		p.DetectFile = ChatBinLinux
	}
	return p
}

// ChatRegistry är chattprogrammets inställningar i Windows: företagets
// server förinställd, och ingen egen uppdatering eftersom klienthanteringen
// uppdaterar programmet.
func ChatRegistry(c *klientapi.Chat) []klientapi.RegistryValue {
	if c == nil {
		return nil
	}
	return []klientapi.RegistryValue{
		{Key: chatPolicyKey + `\DefaultServerList`, Name: c.Name, Type: klientapi.String, Value: c.URL},
		{Key: chatPolicyKey, Name: "EnableAutoUpdater", Type: klientapi.DWord, Value: "0"},
	}
}
