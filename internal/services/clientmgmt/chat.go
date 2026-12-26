package clientmgmt

// The chat program (Mattermost Desktop) on all computers: Windows, Mac and
// Linux. The installation files come along on the USB stick (make klienter),
// locked with a checksum, and the agent reinstalls them when they are replaced.

import (
	"path/filepath"
	"strings"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

// The chat program's installation files among the built-in files. The MSI
// is in BuiltinDir, the rest in UnixDir.
const (
	ChatMSI = "mattermost-windows-amd64.msi"
	ChatDMG = "mattermost-darwin-universal.dmg"
)

// Where the chat program ends up, so that the agent sees that it is installed.
const (
	ChatExeWindows = `C:\Program Files\Mattermost\Mattermost.exe`
	ChatAppMac     = "/Applications/Mattermost.app"
	ChatBinLinux   = "/opt/Mattermost/com.Mattermost.Desktop"
)

// The chat program's settings in Windows (the same as Mattermost's GPO).
const chatPolicyKey = `SOFTWARE\Policies\Mattermost`

// ChatFile is the chat program's installation file for a platform, or ""
// if there is nothing for it. format is deb or rpm on Linux.
func ChatFile(platform, arch, format string) string {
	switch platform {
	case clientapi.Windows:
		if arch == "" || arch == "amd64" {
			return ChatMSI
		}
	case clientapi.Darwin:
		return ChatDMG
	case clientapi.Linux:
		if format != "rpm" {
			format = "deb"
		}
		if arch == "amd64" || arch == "arm64" {
			return "mattermost-linux-" + arch + "." + format
		}
	}
	return ""
}

// isChatFile says whether name is one of the chat program's files.
func isChatFile(name string) bool {
	for _, p := range [][3]string{{clientapi.Windows, "amd64", ""}, {clientapi.Darwin, "arm64", ""},
		{clientapi.Linux, "amd64", "deb"}, {clientapi.Linux, "arm64", "deb"}, {clientapi.Linux, "amd64", "rpm"}, {clientapi.Linux, "arm64", "rpm"}} {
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

// chatPackage is the chat program as a package for the computer, or nil if the chat
// does not exist or the file is missing.
func (s *Server) chatPackage(rep clientapi.Report) *clientapi.Package {
	if s.Chat == nil {
		return nil
	}
	platform := clientapi.PlatformOf(rep)
	name := ChatFile(platform, rep.Arch, rep.PackageFormat)
	// An older agent on Mac would try to run the disk image as a program.
	if name == "" || (platform == clientapi.Darwin && !rep.PackageUpgrade) {
		return nil
	}
	sum, err := s.fileHash(s.chatPath(name))
	if err != nil {
		return nil
	}
	p := &clientapi.Package{Name: name, Platform: platform, SHA256: sum, Upgrade: true,
		URL: strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + name}
	switch platform {
	case clientapi.Windows:
		p.DetectFile = ChatExeWindows
	case clientapi.Darwin:
		p.DetectFile = ChatAppMac
	default:
		p.DetectFile = ChatBinLinux
	}
	return p
}

// chatProgram is how the chat program is recognised when it is removed: the
// names in its .msi, .dmg, .deb and .rpm.
var chatProgram = clientapi.Removal{Name: "Mattermost", MSI: "Mattermost", MacApp: "Mattermost.app", LinuxPackage: "mattermost-desktop"}

// addChat adds the chat to the answer to a check-in: a shortcut to it, and the
// chat program with its settings, or its removal.
func (s *Server) addChat(in *clientapi.Instructions, platform string, rep clientapi.Report) {
	if s.Chat == nil {
		return
	}
	if platform != clientapi.Linux {
		in.Shortcuts = append(in.Shortcuts, clientapi.Link{Name: "Chat", URL: s.Chat.URL})
	}
	if s.RemoveChatProgram {
		in.Remove = append(in.Remove, chatProgram)
		return
	}
	if p := s.chatPackage(rep); p != nil {
		in.Packages = append(in.Packages, *p)
	}
	if platform == clientapi.Windows {
		in.Registry = append(in.Registry, ChatRegistry(s.Chat)...)
	} else {
		in.Chat = s.Chat
	}
}

// ChatRegistry is the chat program's settings in Windows: the company's
// server preset, and no own updates since client management
// updates the program.
func ChatRegistry(c *clientapi.Chat) []clientapi.RegistryValue {
	if c == nil {
		return nil
	}
	return []clientapi.RegistryValue{
		{Key: chatPolicyKey + `\DefaultServerList`, Name: c.Name, Type: clientapi.String, Value: c.URL},
		{Key: chatPolicyKey, Name: "EnableAutoUpdater", Type: clientapi.DWord, Value: "0"},
	}
}
