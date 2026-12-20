package klient

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/klientagent"
	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pki"
)

func TestMacAndLinuxAgainstServer(t *testing.T) {
	dir := t.TempDir()
	unix := filepath.Join(dir, "klienter")
	_ = os.MkdirAll(unix, 0o755)
	for _, p := range UnixPlatforms {
		_ = os.WriteFile(filepath.Join(unix, "ec-klient-"+p), []byte("agent "+p), 0o644)
		_ = os.WriteFile(filepath.Join(unix, "socd-agent-"+p), []byte("socd "+p), 0o644)
	}
	company, _ := pki.NewCA("Företagets CA")
	agentCA, _ := pki.NewCA("Klientagenter")
	srvCert, _ := company.IssueKeyPair("klient.exempel.se", pki.Server, []string{"127.0.0.1"}, time.Hour)
	store, err := OpenStore(filepath.Join(dir, "klienter.json"), klientapi.Policy{Updates: klientapi.UpdatePolicy{Automatic: true, Hour: 3}})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: store, CA: agentCA, Token: "hemlig-token", CompanyCA: pki.EncodeCert(company.Cert),
		BuiltinDir: filepath.Join(dir, "windows"), UnixDir: unix, PackageDir: filepath.Join(dir, "paket"),
		Socd: &klientapi.Socd{Server: "soc.exempel.se:6514"},
		SignSocd: func(_ context.Context, csrPEM, name string) (klientapi.SocdCertResponse, error) {
			csr, err := parseCSR(csrPEM)
			if err != nil {
				return klientapi.SocdCertResponse{}, err
			}
			c, _ := company.Issue(csr.PublicKey, name, pki.Client, nil, time.Hour)
			return klientapi.SocdCertResponse{Certificate: string(pki.EncodeCert(c)), CA: string(pki.EncodeCert(company.Cert))}, nil
		}}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: agentCA.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	ts.StartTLS()
	defer ts.Close()
	s.BaseURL = ts.URL

	// Dirigenten berättar om nätet.
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	put := func(path string, v any) int {
		b, _ := json.Marshal(v)
		req, _ := http.NewRequest(http.MethodPut, admin.URL+path, strings.NewReader(string(b)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	env := klientapi.Environment{
		Wifi:   &klientapi.Wifi{SSID: "Företaget", ServerName: "radius.exempel.se"},
		Shares: []klientapi.Share{{Name: "Gemensam", URL: "smb://filer.exempel.se/gemensam"}},
		Links:  []klientapi.Link{{Name: "Chatt", URL: "https://chatt.exempel.se"}},
	}
	if c := put("/v1/miljo", klientapi.Environment{Wifi: &klientapi.Wifi{SSID: `a"b`, ServerName: "radius.exempel.se"}}); c != 422 {
		t.Errorf("SSID med citattecken gav %d", c)
	}
	if c := put("/v1/miljo", env); c != 204 {
		t.Fatalf("miljö: %d", c)
	}
	// Ett Linux-paket och ett Windows-paket i policyn; bara Linux-paketet ska nå Linux.
	_ = os.MkdirAll(s.PackageDir, 0o700)
	_ = os.WriteFile(filepath.Join(s.PackageDir, "verktyg.deb"), []byte("deb"), 0o600)
	_ = os.WriteFile(filepath.Join(s.PackageDir, "verktyg.msi"), []byte("msi"), 0o600)
	pol := store.Policy()
	pol.Packages = []klientapi.Package{
		{Name: "verktyg.deb", Platform: klientapi.Linux, DetectFile: "/usr/bin/verktyg"},
		{Name: "verktyg.msi", DetectKey: `SOFTWARE\Verktyg`},
	}
	if c := put("/v1/policy", pol); c != 204 {
		t.Fatalf("policy: %d", c)
	}

	// install.sh har CA:n, token och kontrollsummorna, och är giltig sh.
	resp, err := ts.Client().Get(ts.URL + "/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, want := range []string{"BEGIN CERTIFICATE", "hemlig-token", "linux-arm64) sum=", "darwin-arm64) sum=", ts.URL + "/agent/ec-klient-$os-$arch"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install.sh saknar %q", want)
		}
	}
	sh := filepath.Join(dir, "install.sh")
	_ = os.WriteFile(sh, script, 0o644)
	if out, err := exec.Command("sh", "-n", sh).CombinedOutput(); err != nil {
		t.Errorf("install.sh: %v %s", err, out)
	}
	// Agenterna för Mac och Linux kan hämtas utan certifikat, men inget annat.
	for path, code := range map[string]int{"/agent/ec-klient-darwin-arm64": 200, "/agent/socd-agent-linux-amd64": 404, "/agent/..%2fklienter.json": 404} {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != code {
			t.Errorf("%s gav %d, väntade %d", path, resp.StatusCode, code)
		}
	}

	// Profilen för Mac är giltig XML med CA och Wi-Fi.
	mc, err := s.MobileConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(mc, new(struct{})); err != nil {
		t.Errorf("mobileconfig är inte giltig XML: %v", err)
	}
	for _, want := range []string{"com.apple.security.root", "com.apple.wifi.managed", "<string>Företaget</string>", "<string>radius.exempel.se</string>", "<integer>21</integer>"} {
		if !strings.Contains(string(mc), want) {
			t.Errorf("mobileconfig saknar %q", want)
		}
	}

	// En simulerad Linux-dator registrerar sig och får sina instruktioner.
	adir := filepath.Join(dir, "linux")
	_ = klientagent.SaveConfig(adir, klientagent.Config{Server: ts.URL, Token: "hemlig-token"})
	sys := &klientagent.Simulated{Dir: adir, Platform: klientapi.Linux}
	a := &klientagent.Agent{Dir: adir, Sys: sys, RootCAs: company.Pool(), Version: "test"}
	for i := 0; i < 2; i++ {
		if _, err := a.Checkin(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var sim struct {
		Registry   map[string]string       `json:"registry"`
		Installed  []string                `json:"installed"`
		Socd       *klientapi.Socd         `json:"socd"`
		Configured *klientapi.Instructions `json:"configured"`
		Hardened   string                  `json:"hardened"`
	}
	sb, _ := os.ReadFile(filepath.Join(adir, "simulerad.json"))
	_ = json.Unmarshal(sb, &sim)
	if len(sim.Registry) != 0 {
		t.Errorf("Linux fick registervärden: %v", sim.Registry)
	}
	if sim.Hardened != "linux.sh" {
		t.Errorf("Linux fick härdningsskriptet %q", sim.Hardened)
	}
	c := sim.Configured
	if c == nil || !strings.Contains(c.CA, "BEGIN CERTIFICATE") || c.Wifi == nil || c.Wifi.SSID != "Företaget" || len(c.Shares) != 1 || len(c.Links) != 1 || c.Updates == nil || c.Updates.Hour != 3 {
		t.Fatalf("instruktioner: %+v", c)
	}
	if sim.Socd == nil || !strings.HasSuffix(sim.Socd.AgentURL, "/v1/paket/socd-agent-linux-"+sys.Report().Arch) {
		t.Errorf("socd-agent: %+v", sim.Socd)
	}
	clients := store.Clients()
	if len(clients) != 1 || clients[0].Report.Platform != klientapi.Linux || len(clients[0].Report.Packages) != 1 || clients[0].Report.Packages[0].Name != "verktyg.deb" {
		t.Fatalf("klienter: %+v", clients[0].Report)
	}
}

func TestValidateUnixPackages(t *testing.T) {
	for name, p := range map[string]klientapi.Package{
		"mac utan pkg":   {Name: "a.dmg", Platform: klientapi.Darwin, DetectFile: "/Applications/A.app"},
		"linux utan fil": {Name: "a.deb", Platform: klientapi.Linux, DetectKey: `SOFTWARE\A`},
		"relativ fil":    {Name: "a.deb", Platform: klientapi.Linux, DetectFile: "usr/bin/a"},
		"okänd":          {Name: "a.apk", Platform: "android", DetectFile: "/a"},
	} {
		if Validate(klientapi.Policy{Packages: []klientapi.Package{p}}) == nil {
			t.Errorf("%s godtogs", name)
		}
	}
	if err := Validate(klientapi.Policy{Packages: []klientapi.Package{{Name: "Firefox.pkg", Platform: klientapi.Darwin, DetectFile: "/Applications/Firefox.app"}}}); err != nil {
		t.Error(err)
	}
}
