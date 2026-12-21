//go:build !windows

package klient

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/klientagent"
	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/klient/harda"
	"github.com/clbi/emergencycompany/internal/version"
)

func TestAgentAgainstServer(t *testing.T) {
	dir := t.TempDir()
	builtin := filepath.Join(dir, "windows")
	_ = os.MkdirAll(builtin, 0o755)
	_ = os.WriteFile(filepath.Join(builtin, AgentFile), []byte("agent"), 0o644)
	_ = os.WriteFile(filepath.Join(builtin, SocdAgentFile), []byte("socd-agent"), 0o644)

	company, _ := pki.NewCA("Företagets CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), klientapi.Policy{Updates: klientapi.UpdatePolicy{Automatic: true, Hour: 3, DeferQualityDays: 2}})
	if err != nil {
		t.Fatal(err)
	}
	var signedName string
	s := &Server{Store: store, CA: agentCA, Token: "hemlig-token", CompanyCA: pki.EncodeCert(company.Cert),
		BuiltinDir: builtin, PackageDir: filepath.Join(dir, "paket"), Socd: &klientapi.Socd{Server: "soc.exempel.se:6514"},
		SignSocd: func(_ context.Context, csrPEM, name string) (klientapi.SocdCertResponse, error) {
			signedName = name
			csr, err := parseCSR(csrPEM)
			if err != nil {
				return klientapi.SocdCertResponse{}, err
			}
			c, err := company.Issue(csr.PublicKey, name, pki.Client, nil, time.Hour)
			if err != nil {
				return klientapi.SocdCertResponse{}, err
			}
			return klientapi.SocdCertResponse{Certificate: string(pki.EncodeCert(c)), CA: string(pki.EncodeCert(company.Cert))}, nil
		}}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	// setup.ps1 har CA:n, token och agentens kontrollsumma.
	script, err := s.SetupScript()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("agent"))
	for _, want := range []string{"BEGIN CERTIFICATE", "hemlig-token", strings.ToUpper(hex.EncodeToString(sum[:])), ts.URL + "/agent/ec-klient.exe", "\r\n"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("setup.ps1 saknar %q", want)
		}
	}

	// Ett paket laddas upp och läggs i policyn.
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(http.MethodPut, admin.URL+"/v1/paket/firefox.msi", strings.NewReader("msi-data"))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("uppladdning: %v %v", err, resp)
	}
	pol := store.Policy()
	pol.Packages = []klientapi.Package{{Name: "firefox.msi", DetectKey: `SOFTWARE\Mozilla\Mozilla Firefox`, Args: []string{`SOFTWARE\Mozilla\Mozilla Firefox`}}}
	b, _ := json.Marshal(pol)
	req, _ = http.NewRequest(http.MethodPut, admin.URL+"/v1/policy", strings.NewReader(string(b)))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 204 {
		t.Fatalf("policy: %v %v", err, resp)
	}

	// Agenten installeras med fel token först.
	adir := filepath.Join(dir, "agent")
	agent := func() *klientagent.Agent {
		return &klientagent.Agent{Dir: adir, Sys: &klientagent.Simulated{Dir: adir}, RootCAs: company.Pool(), Version: "test"}
	}
	_ = klientagent.SaveConfig(adir, klientagent.Config{Server: ts.URL, Token: "fel"})
	if _, err := agent().Checkin(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("fel token godtogs: %v", err)
	}
	_ = klientagent.SaveConfig(adir, klientagent.Config{Server: ts.URL, Token: "hemlig-token"})
	a := agent()
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Andra incheckningen rapporterar paketet som installerat.
	next, err := a.Checkin(context.Background())
	if err != nil || next != 5*time.Minute {
		t.Fatalf("%v %v", next, err)
	}
	var sim struct {
		Registry  map[string]string `json:"registry"`
		Installed []string          `json:"installed"`
		Socd      *klientapi.Socd   `json:"socd"`
		Hardened  string            `json:"hardened"`
		Admin     string            `json:"localAdmin"`
		Builtin   bool              `json:"builtinDisabled"`
	}
	sb, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
	_ = json.Unmarshal(sb, &sim)
	if sim.Registry[auKey+`\AUOptions`] != "4" || sim.Registry[auKey+`\ScheduledInstallTime`] != "3" || sim.Registry[wuKey+`\DeferQualityUpdatesPeriodInDays`] != "2" {
		t.Errorf("Windows Update-policy: %v", sim.Registry)
	}
	if sim.Hardened != "windows.ps1" {
		t.Errorf("härdningsskriptet kördes inte: %q", sim.Hardened)
	}
	if len(sim.Installed) != 1 {
		t.Errorf("paketet installerades %d gånger", len(sim.Installed))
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
	// Administratörslösenordet och BitLocker-nyckeln finns hos
	// klienthanteringen innan de används (ADR 0016).
	if !sim.Builtin || !strings.HasPrefix(sim.Admin, LocalAdminName+":") {
		t.Errorf("administratörskontot: %q, inbyggda avstängd %v", sim.Admin, sim.Builtin)
	}
	sec, _ := store.Secrets(clients[0].ID)
	if len(sec) != 2 || sec[0].Kind != klientapi.EscrowBitLocker || sec[1].Kind != klientapi.EscrowAdmin || LocalAdminName+":"+sec[1].Secret != sim.Admin {
		t.Errorf("hemligheter: %+v", sec)
	}
	if clients[0].Report.LocalAdmin != LocalAdminName || clients[0].Report.BitLocker != "krypterad" {
		t.Errorf("rapporten: %q %q", clients[0].Report.LocalAdmin, clients[0].Report.BitLocker)
	}
	if b, _ := json.Marshal(clients); strings.Contains(string(b), sec[1].Secret) {
		t.Error("listan över datorer visar lösenordet")
	}
	if h := clients[0].Report.Hardening; h == nil || h.SHA256 != harda.For(klientapi.Windows).SHA256 || h.Error != "" {
		t.Errorf("härdningen rapporterades inte: %+v", h)
	}
	if _, err := os.Stat(filepath.Join(adir, "paket", "firefox.msi")); !os.IsNotExist(err) {
		t.Error("installationsfilen låg kvar")
	}
	if sim.Registry[auKey+`\AllowMUUpdateService`] != "1" {
		t.Errorf("Microsofts andra program uppdateras inte: %v", sim.Registry)
	}

	// En ny version av socd-agent installeras om (ADR 0021).
	_ = os.WriteFile(filepath.Join(builtin, SocdAgentFile), []byte("socd-agent 2"), 0o644)
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	var inst struct{ Socd string }
	ib, _ := os.ReadFile(filepath.Join(adir, "installerat.json"))
	_ = json.Unmarshal(ib, &inst)
	if s2 := sha256.Sum256([]byte("socd-agent 2")); inst.Socd != hex.EncodeToString(s2[:]) {
		t.Errorf("den nya socd-agent installerades inte: %q", inst.Socd)
	}

	// Klientagenten byter ut sig själv när klienthanteringen har en annan
	// version.
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "v2026.12.20"
	a.Exe = filepath.Join(dir, "ec-klient.exe")
	_ = os.WriteFile(a.Exe, []byte("gammal agent"), 0o755)
	if _, err := a.Checkin(context.Background()); !errors.Is(err, klientagent.ErrUpdated) {
		t.Fatalf("agenten uppdaterade sig inte: %v", err)
	}
	if b, _ := os.ReadFile(a.Exe); string(b) != "agent" {
		t.Errorf("programmet är %q efter uppdateringen", b)
	}
	if b, _ := os.ReadFile(a.Exe + ".forra"); string(b) != "gammal agent" {
		t.Errorf("den förra versionen sparades inte: %q", b)
	}
	a.Version = "v2026.12.20"
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatalf("agent med rätt version: %v", err)
	}

	// Spärrad dator får inte checka in.
	_ = store.Revoke(clients[0].ID)
	if _, err := a.Checkin(context.Background()); err == nil {
		t.Fatal("spärrad dator checkade in")
	}
}

func TestValidatePolicy(t *testing.T) {
	ok := klientapi.Policy{Registry: []klientapi.RegistryValue{{Key: `SOFTWARE\Policies\X`, Name: "Y", Type: "dword", Value: "1"}}}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]klientapi.Policy{
		"HKCU":            {Registry: []klientapi.RegistryValue{{Key: `Control Panel\X`, Name: "Y", Type: "dword", Value: "1"}}},
		"dword text":      {Registry: []klientapi.RegistryValue{{Key: `SOFTWARE\X`, Name: "Y", Type: "dword", Value: "x"}}},
		"timme":           {Updates: klientapi.UpdatePolicy{Hour: 24}},
		"paket utan test": {Packages: []klientapi.Package{{Name: "a.msi"}}},
	} {
		if Validate(p) == nil {
			t.Errorf("%s godtogs", name)
		}
	}
}

func TestCCCPAgainstServer(t *testing.T) {
	dir := t.TempDir()
	// Granskningsverktyget som zip, som i GitHubs arkiv.
	tool := filepath.Join(dir, CCCPToolFile)
	f, _ := os.Create(tool)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("wincompliance/unix/wincompliance.sh")
	_, _ = w.Write([]byte("exit 0\n"))
	_ = zw.Close()
	_ = f.Close()

	company, _ := pki.NewCA("Företagets CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), klientapi.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: store, CA: agentCA, Token: "hemlig-token", CompanyCA: pki.EncodeCert(company.Cert),
		BuiltinDir: dir, UnixDir: dir, PackageDir: filepath.Join(dir, "paket"),
		CCCP: &klientapi.CCCP{Server: "https://cccp.exempel.se", Token: "0123456789abcdefghijklmnopqrstuv"}, CCCPTool: tool}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	// Verktyget kan inte skrivas över med ett uppladdat paket.
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(http.MethodPut, admin.URL+"/v1/paket/"+CCCPToolFile, strings.NewReader("ont"))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("uppladdning av verktyget: %v %v", err, resp)
	}

	adir := filepath.Join(dir, "agent")
	_ = klientagent.SaveConfig(adir, klientagent.Config{Server: ts.URL, Token: "hemlig-token"})
	a := &klientagent.Agent{Dir: adir, Sys: &klientagent.Simulated{Dir: adir}, RootCAs: company.Pool(), Version: "test"}
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(adir, "cccp", "tool", "unix", "wincompliance.sh")); err != nil {
		t.Fatalf("verktyget packades inte upp: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(adir, "cccp", "settings.json"))
	if err != nil || !strings.Contains(string(b), "https://cccp.exempel.se") || !strings.Contains(string(b), "0123456789abcdefghijklmnopqrstuv") {
		t.Fatalf("inställningar: %s %v", b, err)
	}
	// Nästa incheckning berättar att datorn granskar sig själv.
	if _, err := a.Checkin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := store.Clients(); len(c) != 1 || c[0].Report == nil || c[0].Report.CCCP == nil || len(c[0].Report.Errors) != 0 {
		t.Fatalf("klienter: %+v", c)
	}
	// Utan verktyg får datorerna ingen CCCP.
	s.CCCPTool = filepath.Join(dir, "saknas.zip")
	if s.cccp() != nil {
		t.Error("CCCP utan verktyg")
	}
}
