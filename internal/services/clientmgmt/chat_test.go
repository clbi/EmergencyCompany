//go:build !windows

package clientmgmt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientagent"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

// All computers get the chat program for their platform, set up for
// the company chat.
func TestChatOnAllComputers(t *testing.T) {
	dir := t.TempDir()
	builtin, unix := filepath.Join(dir, "windows"), filepath.Join(dir, "klienter")
	_ = os.MkdirAll(builtin, 0o755)
	_ = os.MkdirAll(unix, 0o755)
	_ = os.WriteFile(filepath.Join(builtin, ChatMSI), []byte("msi"), 0o644)
	for _, f := range []string{ChatDMG, "mattermost-linux-amd64.deb", "mattermost-linux-arm64.deb", "mattermost-linux-amd64.rpm"} {
		_ = os.WriteFile(filepath.Join(unix, f), []byte(f), 0o644)
	}
	chat := &clientapi.Chat{Name: "The Company Ltd", URL: "https://chatt.exempel.se"}
	s := &Server{BuiltinDir: builtin, UnixDir: unix, BaseURL: "https://klient.exempel.se/", Chat: chat}

	for _, c := range []struct {
		rep          clientapi.Report
		file, detect string
	}{
		{clientapi.Report{}, ChatMSI, ChatExeWindows},
		{clientapi.Report{Platform: "windows", Arch: "amd64"}, ChatMSI, ChatExeWindows},
		{clientapi.Report{Platform: "darwin", Arch: "arm64", PackageUpgrade: true}, ChatDMG, ChatAppMac},
		{clientapi.Report{Platform: "darwin", Arch: "amd64", PackageUpgrade: true}, ChatDMG, ChatAppMac},
		{clientapi.Report{Platform: "linux", Arch: "amd64"}, "mattermost-linux-amd64.deb", ChatBinLinux},
		{clientapi.Report{Platform: "linux", Arch: "arm64", PackageFormat: "deb"}, "mattermost-linux-arm64.deb", ChatBinLinux},
		{clientapi.Report{Platform: "linux", Arch: "amd64", PackageFormat: "rpm"}, "mattermost-linux-amd64.rpm", ChatBinLinux},
	} {
		p := s.chatPackage(c.rep)
		if p == nil || p.Name != c.file || p.DetectFile != c.detect || !p.Upgrade || len(p.SHA256) != 64 ||
			p.URL != "https://klient.exempel.se/v1/paket/"+c.file || !isChatFile(c.file) {
			t.Errorf("%+v: %+v", c.rep, p)
		}
	}
	// If the file, or the chat, is missing there is no package.
	if p := s.chatPackage(clientapi.Report{Platform: "linux", Arch: "arm64", PackageFormat: "rpm"}); p != nil {
		t.Errorf("package without file: %+v", p)
	}
	if p := s.chatPackage(clientapi.Report{Platform: "darwin", Arch: "arm64"}); p != nil {
		t.Errorf("older agent on Mac: %+v", p)
	}
	if p := s.chatPackage(clientapi.Report{Platform: "windows", Arch: "arm64"}); p != nil {
		t.Errorf("Windows on ARM: %+v", p)
	}
	if isChatFile("mattermost-linux-amd64.exe") || isChatFile("ec-klient.exe") {
		t.Error("wrong files count as the chat program")
	}
	off := &Server{BuiltinDir: builtin, UnixDir: unix}
	if p := off.chatPackage(clientapi.Report{}); p != nil {
		t.Errorf("package without chat: %+v", p)
	}

	// A Windows computer gets the program and the server as registry values.
	company, _ := pki.NewCA("Company CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, _ := OpenStore(filepath.Join(dir, "klienter.json"), clientapi.Policy{})
	s = &Server{Store: store, CA: agentCA, Token: "token", CompanyCA: pki.EncodeCert(company.Cert), BuiltinDir: builtin,
		UnixDir: unix, PackageDir: filepath.Join(dir, "paket"), Chat: chat}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	adir := filepath.Join(dir, "agent")
	_ = clientagent.SaveConfig(adir, clientagent.Config{Server: ts.URL, Token: "token"})
	a := &clientagent.Agent{Dir: adir, Sys: &clientagent.Simulated{Dir: adir}, RootCAs: company.Pool(), Version: "test"}
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Registry map[string]string `json:"registry"`
	}
	b, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
	_ = json.Unmarshal(b, &st)
	if st.Registry[`SOFTWARE\Policies\Mattermost\DefaultServerList\The Company Ltd`] != chat.URL ||
		st.Registry[`SOFTWARE\Policies\Mattermost\EnableAutoUpdater`] != "0" {
		t.Errorf("registret: %v", st.Registry)
	}
	// The agent fetched the program; it shows in the next check-in.
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := store.Clients()[0].Report; r == nil || len(r.Packages) != 1 || r.Packages[0].Name != ChatMSI ||
		r.Packages[0].Error != "installed, but not visible" {
		t.Errorf("paketen: %+v", r)
	}

	// When the chat is used in the browser the program is removed instead. The
	// shortcut is there both before and after.
	s.RemoveChatProgram = true
	state := func() (installed []string, shortcuts []clientapi.Link) {
		var st struct {
			Installed []string         `json:"installed"`
			Shortcuts []clientapi.Link `json:"shortcuts"`
		}
		b, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
		_ = json.Unmarshal(b, &st)
		return st.Installed, st.Shortcuts
	}
	link := []clientapi.Link{{Name: "Chat", URL: chat.URL}}
	if _, got := state(); !slices.Equal(got, link) {
		t.Errorf("shortcuts before: %v", got)
	}
	_ = (&clientagent.Simulated{Dir: adir}).Install(context.Background(), "", []string{"Mattermost"})
	for range 2 {
		if _, err := a.Checkin(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if installed, got := state(); len(installed) != 0 || !slices.Equal(got, link) {
		t.Errorf("after the removal: %v %v", installed, got)
	}
	if r := store.Clients()[0].Report; len(r.Packages) != 0 || !slices.Equal(r.Removals, []clientapi.RemovalResult{{Name: "Mattermost", Gone: true}}) {
		t.Errorf("the report after the removal: %+v", r)
	}

	// The files are only handed out to computers with certificates.
	resp, err := ts.Client().Get(ts.URL + "/v1/paket/" + ChatDMG)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("without certificate: %s", resp.Status)
	}
}

// What the computers are told about the chat, with the program and without it.
func TestAddChat(t *testing.T) {
	unix := t.TempDir()
	_ = os.WriteFile(filepath.Join(unix, "mattermost-linux-amd64.deb"), []byte("deb"), 0o644)
	for _, platform := range []string{clientapi.Windows, clientapi.Darwin, clientapi.Linux} {
		s := &Server{UnixDir: unix, BuiltinDir: unix, Chat: &clientapi.Chat{Name: "Ltd", URL: "https://chatt.exempel.se"}}
		rep := clientapi.Report{Platform: platform, Arch: "amd64"}
		var with, without clientapi.Instructions
		s.addChat(&with, platform, rep)
		s.RemoveChatProgram = true
		s.addChat(&without, platform, rep)
		if len(with.Remove) != 0 || (platform == clientapi.Windows) != (len(with.Registry) > 0) || (platform == clientapi.Windows) != (with.Chat == nil) ||
			(platform == clientapi.Linux) != (len(with.Packages) == 1) {
			t.Errorf("%s with the program: %+v", platform, with)
		}
		if len(without.Remove) != 1 || len(without.Registry)+len(without.Packages) != 0 || without.Chat != nil {
			t.Errorf("%s without the program: %+v", platform, without)
		}
		for _, in := range []clientapi.Instructions{with, without} {
			if (platform == clientapi.Linux) != (len(in.Shortcuts) == 0) {
				t.Errorf("%s: shortcuts %v", platform, in.Shortcuts)
			}
		}
	}
	var in clientapi.Instructions
	if (&Server{RemoveChatProgram: true}).addChat(&in, clientapi.Windows, clientapi.Report{}); in.Remove != nil || in.Shortcuts != nil {
		t.Errorf("without a chat: %+v", in)
	}
}
