//go:build !windows

package clientmgmt

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientagent"
	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt/hardening"
	"github.com/clbi/emergencycompany/internal/version"
)

func TestAgentAgainstServer(t *testing.T) {
	dir := t.TempDir()
	builtin := filepath.Join(dir, "windows")
	_ = os.MkdirAll(builtin, 0o755)
	_ = os.WriteFile(filepath.Join(builtin, AgentFile), []byte("agent"), 0o644)
	_ = os.WriteFile(filepath.Join(builtin, SocdAgentFile), []byte("socd-agent"), 0o644)

	company, _ := pki.NewCA("Company CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), clientapi.Policy{Updates: clientapi.UpdatePolicy{Automatic: true, Hour: 3, DeferQualityDays: 2}})
	if err != nil {
		t.Fatal(err)
	}
	var signedName string
	s := &Server{ChatURL: "https://chatt.exempel.se", Store: store, CA: agentCA, Token: "hemlig-token", CompanyCA: pki.EncodeCert(company.Cert),
		BuiltinDir: builtin, PackageDir: filepath.Join(dir, "paket"), Socd: &clientapi.Socd{Server: "soc.exempel.se:6514"},
		SignSocd: func(_ context.Context, csrPEM, name string) (clientapi.SocdCertResponse, error) {
			signedName = name
			csr, err := parseCSR(csrPEM)
			if err != nil {
				return clientapi.SocdCertResponse{}, err
			}
			c, err := company.Issue(csr.PublicKey, name, pki.Client, nil, time.Hour)
			if err != nil {
				return clientapi.SocdCertResponse{}, err
			}
			return clientapi.SocdCertResponse{Certificate: string(pki.EncodeCert(c)), CA: string(pki.EncodeCert(company.Cert))}, nil
		}}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	// setup.ps1 has the CA and the token. It fetches the agent's checksum, so
	// that the answer files stay valid when the agent is updated.
	script, err := s.SetupScript()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("agent"))
	for _, want := range []string{"BEGIN CERTIFICATE", "hemlig-token", ts.URL + "/agent/ec-klient.exe", ts.URL + "/agent/ec-klient.exe.sha256", "\r\n"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("setup.ps1 lacks %q", want)
		}
	}
	if strings.Contains(strings.ToLower(string(script)), hex.EncodeToString(sum[:])) {
		t.Error("setup.ps1 changes with the agent")
	}
	resp, err := ts.Client().Get(ts.URL + "/agent/ec-klient.exe.sha256")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.EqualFold(strings.TrimSpace(string(got)), hex.EncodeToString(sum[:])) {
		t.Errorf("the agent's checksum: %q", got)
	}

	// A package is uploaded and put in the policy.
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(http.MethodPut, admin.URL+"/v1/paket/firefox.msi", strings.NewReader("msi-data"))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("uppladdning: %v %v", err, resp)
	}
	pol := store.Policy()
	pol.Packages = []clientapi.Package{{Name: "firefox.msi", DetectKey: `SOFTWARE\Mozilla\Mozilla Firefox`, Args: []string{`SOFTWARE\Mozilla\Mozilla Firefox`}}}
	b, _ := json.Marshal(pol)
	req, _ = http.NewRequest(http.MethodPut, admin.URL+"/v1/policy", strings.NewReader(string(b)))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 204 {
		t.Fatalf("policy: %v %v", err, resp)
	}

	// The agent is installed with the wrong token first.
	adir := filepath.Join(dir, "agent")
	agent := func() *clientagent.Agent {
		return &clientagent.Agent{Dir: adir, Sys: &clientagent.Simulated{Dir: adir}, RootCAs: company.Pool(), Version: "test"}
	}
	_ = clientagent.SaveConfig(adir, clientagent.Config{Server: ts.URL, Token: "wrong"})
	if _, err := agent().Checkin(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("wrong token was accepted: %v", err)
	}
	_ = clientagent.SaveConfig(adir, clientagent.Config{Server: ts.URL, Token: "hemlig-token"})
	a := agent()
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The second check-in reports the package as installed.
	next, err := a.Checkin(context.Background())
	if err != nil || next != 5*time.Minute {
		t.Fatalf("%v %v", next, err)
	}
	var sim struct {
		Registry  map[string]string `json:"registry"`
		Installed []string          `json:"installed"`
		Socd      *clientapi.Socd   `json:"socd"`
		Hardened  string            `json:"hardened"`
		Admin     string            `json:"localAdmin"`
		Builtin   bool              `json:"builtinDisabled"`
		Shortcuts []clientapi.Link  `json:"shortcuts"`
	}
	sb, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
	_ = json.Unmarshal(sb, &sim)
	if sim.Registry[auKey+`\AUOptions`] != "4" || sim.Registry[auKey+`\ScheduledInstallTime`] != "3" || sim.Registry[wuKey+`\DeferQualityUpdatesPeriodInDays`] != "2" {
		t.Errorf("Windows Update-policy: %v", sim.Registry)
	}
	if len(sim.Shortcuts) != 1 || sim.Shortcuts[0].URL != "https://chatt.exempel.se" {
		t.Errorf("shortcuts: %+v", sim.Shortcuts)
	}
	if sim.Hardened != "windows.ps1" {
		t.Errorf("the hardening script did not run: %q", sim.Hardened)
	}
	if len(sim.Installed) != 1 {
		t.Errorf("the package was installed %d times", len(sim.Installed))
	}
	if sim.Socd == nil || sim.Socd.Server != "soc.exempel.se:6514" {
		t.Errorf("socd-agent: %+v", sim.Socd)
	}
	host, _ := os.Hostname()
	if signedName != "klient-"+strings.ToLower(host) {
		t.Errorf("socd-certifikatet fick namnet %q", signedName)
	}
	clients := store.Clients()
	if len(clients) != 1 || clients[0].Report == nil || !clients[0].Report.Socd || len(clients[0].Report.Packages) != 1 || !clients[0].Report.Packages[0].Installed {
		t.Fatalf("klienter: %+v", clients)
	}
	// The administrator password and the BitLocker key are with
	// client management before they are used (ADR 0016).
	if !sim.Builtin || !strings.HasPrefix(sim.Admin, LocalAdminName+":") {
		t.Errorf("the administrator account: %q, built-in disabled %v", sim.Admin, sim.Builtin)
	}
	sec, _ := store.Secrets(clients[0].ID)
	if len(sec) != 2 || sec[0].Kind != clientapi.EscrowBitLocker || sec[1].Kind != clientapi.EscrowAdmin || LocalAdminName+":"+sec[1].Secret != sim.Admin {
		t.Errorf("hemligheter: %+v", sec)
	}
	if clients[0].Report.LocalAdmin != LocalAdminName || clients[0].Report.BitLocker != "encrypted" {
		t.Errorf("rapporten: %q %q", clients[0].Report.LocalAdmin, clients[0].Report.BitLocker)
	}
	if b, _ := json.Marshal(clients); strings.Contains(string(b), sec[1].Secret) {
		t.Error("the list of computers shows the password")
	}
	if h := clients[0].Report.Hardening; h == nil || h.SHA256 != hardening.For(clientapi.Windows).SHA256 || h.Error != "" {
		t.Errorf("the hardening was not reported: %+v", h)
	}
	if _, err := os.Stat(filepath.Join(adir, "paket", "firefox.msi")); !os.IsNotExist(err) {
		t.Error("the installation file remained")
	}
	if sim.Registry[auKey+`\AllowMUUpdateService`] != "1" {
		t.Errorf("Microsoft's other programs are not updated: %v", sim.Registry)
	}

	// A new version of socd-agent is reinstalled (ADR 0021).
	_ = os.WriteFile(filepath.Join(builtin, SocdAgentFile), []byte("socd-agent 2"), 0o644)
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	var inst struct{ Socd string }
	ib, _ := os.ReadFile(filepath.Join(adir, "installerat.json"))
	_ = json.Unmarshal(ib, &inst)
	if s2 := sha256.Sum256([]byte("socd-agent 2")); inst.Socd != hex.EncodeToString(s2[:]) {
		t.Errorf("the new socd-agent was not installed: %q", inst.Socd)
	}

	// The client agent replaces itself when client management has another
	// version.
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "v2026.12.20"
	a.Exe = filepath.Join(dir, "ec-klient.exe")
	_ = os.WriteFile(a.Exe, []byte("gammal agent"), 0o755)
	if _, err := a.Checkin(context.Background()); !errors.Is(err, clientagent.ErrUpdated) {
		t.Fatalf("the agent did not update itself: %v", err)
	}
	if b, _ := os.ReadFile(a.Exe); string(b) != "agent" {
		t.Errorf("the program is %q after the update", b)
	}
	if b, _ := os.ReadFile(a.Exe + ".forra"); string(b) != "gammal agent" {
		t.Errorf("the previous version was not saved: %q", b)
	}
	a.Version = "v2026.12.20"
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatalf("agent with the right version: %v", err)
	}

	// A blocked computer may not check in.
	_ = store.Revoke(clients[0].ID)
	if _, err := a.Checkin(context.Background()); err == nil {
		t.Fatal("a blocked computer checked in")
	}
}

func TestValidatePolicy(t *testing.T) {
	ok := clientapi.Policy{Registry: []clientapi.RegistryValue{{Key: `SOFTWARE\Policies\X`, Name: "Y", Type: "dword", Value: "1"}}}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]clientapi.Policy{
		"HKCU":                 {Registry: []clientapi.RegistryValue{{Key: `Control Panel\X`, Name: "Y", Type: "dword", Value: "1"}}},
		"dword text":           {Registry: []clientapi.RegistryValue{{Key: `SOFTWARE\X`, Name: "Y", Type: "dword", Value: "x"}}},
		"timme":                {Updates: clientapi.UpdatePolicy{Hour: 24}},
		"package without test": {Packages: []clientapi.Package{{Name: "a.msi"}}},
	} {
		if Validate(p) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestCCCPAgainstServer(t *testing.T) {
	dir := t.TempDir()
	// The audit tool as a zip, as in GitHub's archive.
	tool := filepath.Join(dir, CCCPToolFile)
	f, _ := os.Create(tool)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("wincompliance/unix/wincompliance.sh")
	_, _ = w.Write([]byte("exit 0\n"))
	_ = zw.Close()
	_ = f.Close()

	company, _ := pki.NewCA("Company CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), clientapi.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: store, CA: agentCA, Token: "hemlig-token", CompanyCA: pki.EncodeCert(company.Cert),
		BuiltinDir: dir, UnixDir: dir, PackageDir: filepath.Join(dir, "paket"),
		CCCP: &clientapi.CCCP{Server: "https://cccp.exempel.se", Token: "0123456789abcdefghijklmnopqrstuv"}, CCCPTool: tool}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	// The tool cannot be overwritten with an uploaded package.
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(http.MethodPut, admin.URL+"/v1/paket/"+CCCPToolFile, strings.NewReader("ont"))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("upload of the tool: %v %v", err, resp)
	}

	adir := filepath.Join(dir, "agent")
	_ = clientagent.SaveConfig(adir, clientagent.Config{Server: ts.URL, Token: "hemlig-token"})
	a := &clientagent.Agent{Dir: adir, Sys: &clientagent.Simulated{Dir: adir}, RootCAs: company.Pool(), Version: "test"}
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(adir, "cccp", "tool", "unix", "wincompliance.sh")); err != nil {
		t.Fatalf("the tool was not unpacked: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(adir, "cccp", "settings.json"))
	if err != nil || !strings.Contains(string(b), "https://cccp.exempel.se") || !strings.Contains(string(b), "0123456789abcdefghijklmnopqrstuv") {
		t.Fatalf("settings: %s %v", b, err)
	}
	// The next check-in says that the computer audits itself.
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := store.Clients(); len(c) != 1 || c[0].Report == nil || c[0].Report.CCCP == nil || len(c[0].Report.Errors) != 0 {
		t.Fatalf("klienter: %+v", c)
	}
	// Without the tool the computers get no CCCP.
	s.CCCPTool = filepath.Join(dir, "missing.zip")
	if s.cccp() != nil {
		t.Error("CCCP without tool")
	}
}

func TestAppsInstructions(t *testing.T) {
	p := clientapi.Policy{Updates: clientapi.UpdatePolicy{Automatic: true, Hour: 2}, Apps: []string{"Mozilla.Firefox"}}
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	in := Instructions(p, "https://klient", nil, nil)
	if in.Apps == nil || len(in.Apps.IDs) != 1 || !in.Apps.Upgrade || in.Apps.UpgradeHour != 2 || in.Apps.Script == "" || len(in.Apps.SHA256) != 64 {
		t.Errorf("%+v", in.Apps)
	}
	if in := UnixInstructions(p, clientapi.Environment{}, clientapi.Linux, false, "", "", nil, nil); in.Apps != nil {
		t.Error("winget programs on Linux")
	}
	p.Apps = []string{"--force"}
	if Validate(p) == nil {
		t.Error("an invalid id was accepted")
	}
}

// Programs and sign-in with the directory are for Ubuntu, not for other Linux
// computers (ADR 0049 and 0050).
func TestUbuntuInstructions(t *testing.T) {
	p := clientapi.Policy{Updates: clientapi.UpdatePolicy{Automatic: true, Hour: 2}, UbuntuApps: []string{"apt:vlc"}}
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.NewCA("dirigent")
	dir := clientapi.Directory{URL: "ldaps://ldap.exempel.se", BaseDN: "dc=exempel,dc=se", BindDN: "cn=computers,ou=services,dc=exempel,dc=se",
		BindPassword: "secret", CA: string(pki.EncodeCert(ca.Cert)), AdminGroup: "admins"}
	env := clientapi.Environment{Directory: &dir}
	if err := ValidateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	for os, want := range map[string]bool{"Ubuntu 26.04.1 LTS": true, "Fedora Linux 44 (Workstation Edition)": false} {
		in := UnixInstructions(p, env, clientapi.Linux, isUbuntu(clientapi.Linux, os), "", "", nil, nil)
		if (in.Apps != nil) != want || (in.Directory != nil) != want {
			t.Errorf("%s: %+v %+v", os, in.Apps, in.Directory)
		}
	}
	for name, change := range map[string]func(*clientapi.Directory){
		"without TLS":     func(d *clientapi.Directory) { d.URL = "ldap://ldap.exempel.se" },
		"another setting": func(d *clientapi.Directory) { d.BindPassword = "x\nldap_tls_reqcert = never" },
		"another rule":    func(d *clientapi.Directory) { d.AdminGroup = "admins ALL=NOPASSWD:" },
		"no CA":           func(d *clientapi.Directory) { d.CA = "" },
	} {
		d := dir
		change(&d)
		if ValidateEnvironment(clientapi.Environment{Directory: &d}) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	p.UbuntuApps = []string{"apt:vlc-"}
	if Validate(p) == nil {
		t.Error("an invalid id was accepted")
	}
}
