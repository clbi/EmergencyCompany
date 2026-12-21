package klient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/klient/harda"
	pkisvc "github.com/clbi/emergencycompany/internal/services/pki"
	"github.com/clbi/emergencycompany/internal/version"
)

// AgentFile är klientagentens namn bland de inbyggda filerna.
const AgentFile = "ec-klient.exe"

// SocdAgentFile är socd-agent för Windows bland de inbyggda filerna.
const SocdAgentFile = "socd-agent.exe"

// WireGuardMSI är WireGuard för Windows bland de inbyggda filerna. Windows-
// datorerna behöver den för sin VPN-tunnel (ADR 0018).
const WireGuardMSI = "wireguard-amd64.msi"

// WireGuardExe är var WireGuard för Windows installeras.
const WireGuardExe = `C:\Program Files\WireGuard\wireguard.exe`

// CCCPToolFile är granskningsverktyget som datorerna hämtar (ADR 0017).
const CCCPToolFile = "wincompliance-tool.zip"

// Server är klienthanteringens HTTP-delar.
type Server struct {
	Store *Store
	// CA utfärdar agenternas klientcertifikat.
	CA *pki.CA
	// BaseURL är klienthanteringens adress, till exempel https://klient.exempel.se.
	BaseURL string
	// Token är installationstoken som setup.ps1 ger agenten.
	Token string
	// CompanyCA är företagets CA (PEM), som setup.ps1 installerar.
	CompanyCA []byte
	// BuiltinDir har ec-klient.exe och socd-agent.exe.
	BuiltinDir string
	// UnixDir har ec-klient-<os>-<arch> och socd-agent-<os>-<arch> för Mac
	// och Linux (ADR 0015).
	UnixDir string
	// PackageDir har uppladdade paket.
	PackageDir string
	// Socd är var datorerna ska skicka loggar, eller nil.
	Socd *klientapi.Socd
	// CCCP är CCCP-servern och dess registreringstoken, eller nil.
	CCCP *klientapi.CCCP
	// CCCPTool är granskningsverktyget (zip) som datorerna får.
	CCCPTool string
	// Chat är företagets chatt, som chattprogrammet installeras och ställs
	// in för på alla datorer, eller nil.
	Chat *klientapi.Chat
	// SignSocd utfärdar ett klientcertifikat för socd från företagets PKI.
	SignSocd func(ctx context.Context, csrPEM, name string) (klientapi.SocdCertResponse, error)
	// VPN lägger in datorerna i VPN:et, eller nil (ADR 0018). VPNDomain är
	// företagets domän och IP klienthanteringens LAN-adress, som datorerna
	// känner igen kontoret på.
	VPN       VPNService
	VPNDomain string
	IP        string
	Log       *slog.Logger

	mu     sync.Mutex
	hashes map[string]string // sökväg -> sha256, med mtid
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

var validHostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

// fileHash ger SHA-256 för en fil, och minns den tills filen ändras.
func (s *Server) fileHash(p string) (string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("%s|%d|%d", p, st.Size(), st.ModTime().UnixNano())
	s.mu.Lock()
	if h, ok := s.hashes[key]; ok {
		s.mu.Unlock()
		return h, nil
	}
	s.mu.Unlock()
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	s.mu.Lock()
	if s.hashes == nil {
		s.hashes = map[string]string{}
	}
	s.hashes[key] = sum
	s.mu.Unlock()
	return sum, nil
}

// packages ger uppladdade paket (namn -> SHA-256).
func (s *Server) packages() map[string]string {
	out := map[string]string{}
	entries, _ := os.ReadDir(s.PackageDir)
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if h, err := s.fileHash(filepath.Join(s.PackageDir, e.Name())); err == nil {
			out[e.Name()] = h
		}
	}
	return out
}

// SetupScript är setup.ps1, som svarsfilen hämtar och kör i specialize.
func (s *Server) SetupScript() ([]byte, error) {
	sum, err := s.fileHash(filepath.Join(s.BuiltinDir, AgentFile))
	if err != nil {
		return nil, fmt.Errorf("klientagenten saknas: %w", err)
	}
	var buf bytes.Buffer
	err = setupTmpl.Execute(&buf, map[string]string{
		"CA": strings.TrimSpace(string(s.CompanyCA)), "URL": s.BaseURL, "Token": s.Token,
		"AgentURL": strings.TrimRight(s.BaseURL, "/") + "/agent/" + AgentFile, "AgentSHA256": strings.ToUpper(sum),
	})
	return bytes.ReplaceAll(buf.Bytes(), []byte("\n"), []byte("\r\n")), err
}

var setupTmpl = template.Must(template.New("setup").Parse(`# Skapad av EmergencyCompanys klienthantering. Körs som SYSTEM när Windows
# installeras: installerar företagets CA och klientagenten.
$ErrorActionPreference = 'Stop'
$tmp = Join-Path $env:WINDIR 'Temp'
Start-Transcript -Path (Join-Path $tmp 'ec-setup.log') -Append | Out-Null
$ca = @'
{{.CA}}
'@
$caFile = Join-Path $tmp 'ec-foretags-ca.crt'
[IO.File]::WriteAllText($caFile, $ca)
& certutil.exe -f -addstore Root $caFile | Out-Null
if ($LASTEXITCODE -ne 0) { throw "certutil: $LASTEXITCODE" }
$exe = Join-Path $tmp 'ec-klient.exe'
for ($i = 0; $i -lt 30; $i++) {
  try { Invoke-WebRequest -UseBasicParsing -Uri '{{.AgentURL}}' -OutFile $exe; break } catch { Start-Sleep -Seconds 10 }
}
if ((Get-FileHash -Algorithm SHA256 $exe).Hash -ne '{{.AgentSHA256}}') { throw 'fel kontrollsumma för ec-klient.exe' }
& $exe install -server '{{.URL}}' -token '{{.Token}}'
if ($LASTEXITCODE -ne 0) { throw "ec-klient install: $LASTEXITCODE" }
Stop-Transcript | Out-Null
`))

// PublicHandler är det som nås utan klientcertifikat, även över HTTP:
// setup.ps1, företagets CA och klientagenten.
func (s *Server) PublicHandler() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /setup.ps1", func(w http.ResponseWriter, _ *http.Request) {
		b, err := s.SetupScript()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /ca.crt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(s.CompanyCA)
	})
	mux.HandleFunc("GET /agent/"+AgentFile, func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(s.BuiltinDir, AgentFile))
	})
	mux.HandleFunc("GET /agent/{file}", func(w http.ResponseWriter, r *http.Request) {
		f := r.PathValue("file")
		if !validUnixAgent.MatchString(f) || !strings.HasPrefix(f, "ec-klient-") {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(s.UnixDir, f))
	})
	mux.HandleFunc("GET /install.sh", func(w http.ResponseWriter, _ *http.Request) {
		b, err := s.InstallScript()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /foretaget.mobileconfig", func(w http.ResponseWriter, _ *http.Request) {
		b, err := s.MobileConfig()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="foretaget.mobileconfig"`)
		_, _ = w.Write(b)
	})
	return mux
}

// Handler är HTTPS-API:t för agenterna.
func (s *Server) Handler() http.Handler {
	mux := s.PublicHandler()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/checkin", s.agent(s.checkin))
	mux.HandleFunc("POST /v1/socd-cert", s.agent(s.socdCert))
	mux.HandleFunc("POST /v1/escrow", s.agent(s.escrow))
	mux.HandleFunc("GET /v1/paket/{name}", s.agent(func(w http.ResponseWriter, r *http.Request, _ klientapi.Client) {
		name := r.PathValue("name")
		if !validPkg.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		p := filepath.Join(s.PackageDir, name)
		if name == SocdAgentFile || name == WireGuardMSI {
			p = filepath.Join(s.BuiltinDir, name)
		} else if name == CCCPToolFile && s.CCCPTool != "" {
			p = s.CCCPTool
		} else if validUnixAgent.MatchString(name) && strings.HasPrefix(name, "socd-agent-") {
			p = filepath.Join(s.UnixDir, name)
		} else if isChatFile(name) {
			p = s.chatPath(name)
		}
		http.ServeFile(w, r, p)
	}))
	return mux
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req klientapi.EnrollRequest
	if !decode(w, r, &req) {
		return
	}
	if s.Token == "" || req.Token != s.Token {
		s.log().Warn("registration with wrong token", "name", req.Hostname, "from", r.RemoteAddr)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "fel installationstoken"})
		return
	}
	if !validHostname.MatchString(req.Hostname) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltigt datornamn"})
		return
	}
	csr, err := parseCSR(req.CSR)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	id, err := s.Store.Add(strings.ToUpper(req.Hostname))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	cert, err := s.CA.Issue(csr.PublicKey, id, pki.Client, nil, 5*365*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.log().Info("new computer registered", "name", req.Hostname, "id", id, "from", r.RemoteAddr)
	writeJSON(w, http.StatusOK, klientapi.EnrollResponse{ID: id, Certificate: string(pki.EncodeCert(cert)), CA: string(pki.EncodeCert(s.CA.Cert))})
}

func parseCSR(p string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr saknas")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("ogiltig csr: %w", err)
	}
	return csr, nil
}

// agent kräver ett klientcertifikat från klienthanteringens CA för en dator
// som inte spärrats.
func (s *Server) agent(next func(http.ResponseWriter, *http.Request, klientapi.Client)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "klientcertifikat krävs"})
			return
		}
		if _, err := r.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: s.CA.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "okänt klientcertifikat"})
			return
		}
		c, ok := s.Store.Get(r.TLS.PeerCertificates[0].Subject.CommonName)
		if !ok || c.Revoked {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "datorn är spärrad eller okänd"})
			return
		}
		next(w, r, c)
	}
}

func (s *Server) checkin(w http.ResponseWriter, r *http.Request, c klientapi.Client) {
	var rep klientapi.Report
	if !decode(w, r, &rep) {
		return
	}
	if rep.Hostname != "" && !validHostname.MatchString(rep.Hostname) {
		rep.Hostname = ""
	}
	if err := s.Store.Checkin(c.ID, rep); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	for _, e := range rep.Errors {
		s.log().Warn("error on computer", "name", c.Hostname, "error", e)
	}
	if h := rep.Hardening; h != nil && h.Error != "" {
		s.log().Warn("hardening failed on computer", "name", c.Hostname, "error", h.Error)
	}
	platform := klientapi.PlatformOf(rep)
	var in klientapi.Instructions
	switch {
	case platform == klientapi.Windows:
		in = Instructions(s.Store.Policy(), s.BaseURL, s.packages(), s.socdFor(s.BuiltinDir, SocdAgentFile))
	case (platform != klientapi.Darwin && platform != klientapi.Linux) || (rep.Arch != "amd64" && rep.Arch != "arm64"):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "okänd plattform " + platform + "/" + rep.Arch})
		return
	default:
		socd := s.socdFor(s.UnixDir, "socd-agent-"+platform+"-"+rep.Arch)
		in = UnixInstructions(s.Store.Policy(), s.Store.Environment(), platform, string(s.CompanyCA), s.BaseURL, s.packages(), socd)
	}
	in.Hardening = harda.For(platform)
	in.CCCP = s.cccp()
	if platform == klientapi.Windows {
		in.LocalAdmin = &klientapi.LocalAdmin{Name: LocalAdminName, RotateDays: 30}
		in.BitLocker = true
	}
	in.VPN = s.vpnFor(r.Context(), c, rep)
	if in.VPN != nil && platform == klientapi.Windows {
		if p := s.wireguardPackage(); p != nil {
			in.Packages = append([]klientapi.Package{*p}, in.Packages...)
		}
	}
	if s.Chat != nil {
		if p := s.chatPackage(rep); p != nil {
			in.Packages = append(in.Packages, *p)
		}
		if platform == klientapi.Windows {
			in.Registry = append(in.Registry, ChatRegistry(s.Chat)...)
		} else {
			in.Chat = s.Chat
		}
	}
	in.Agent = s.agentFor(platform, rep.Arch)
	if in.Agent != nil && rep.AgentVersion != "" && rep.AgentVersion != in.Agent.Version {
		s.log().Info("the computer gets a new client agent", "name", c.Hostname, "version", rep.AgentVersion, "new_version", in.Agent.Version)
	}
	if rep.RebootRequired {
		s.log().Info("the computer is waiting for a restart after updates", "name", c.Hostname)
	}
	writeJSON(w, http.StatusOK, in)
}

// wireguardPackage är WireGuard för Windows som paket, eller nil om filen
// saknas. DO_NOT_LAUNCH hindrar att programmet öppnas för användaren.
func (s *Server) wireguardPackage() *klientapi.Package {
	sum, err := s.fileHash(filepath.Join(s.BuiltinDir, WireGuardMSI))
	if err != nil {
		return nil
	}
	return &klientapi.Package{Name: WireGuardMSI, Platform: klientapi.Windows, SHA256: sum,
		URL: strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + WireGuardMSI, Args: []string{"DO_NOT_LAUNCH=1"}, DetectFile: WireGuardExe}
}

// agentFor ger klientagenten för plattformen, med samma version som
// klienthanteringen (de byggs tillsammans), eller nil om den saknas eller
// är ett utvecklingsbygge (ADR 0021).
func (s *Server) agentFor(platform, arch string) *klientapi.AgentUpdate {
	if version.Version == "" || version.Version == "dev" {
		return nil
	}
	file, p := AgentFile, filepath.Join(s.BuiltinDir, AgentFile)
	if platform != klientapi.Windows {
		file = "ec-klient-" + platform + "-" + arch
		p = filepath.Join(s.UnixDir, file)
	}
	sum, err := s.fileHash(p)
	if err != nil {
		return nil
	}
	return &klientapi.AgentUpdate{Version: version.Version, URL: strings.TrimRight(s.BaseURL, "/") + "/agent/" + file, SHA256: sum}
}

// cccp ger CCCP-servern och var verktyget finns, eller nil om servern eller
// verktyget saknas.
func (s *Server) cccp() *klientapi.CCCP {
	if s.CCCP == nil || s.CCCPTool == "" {
		return nil
	}
	sum, err := s.fileHash(s.CCCPTool)
	if err != nil {
		return nil
	}
	c := *s.CCCP
	c.ToolURL = strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + CCCPToolFile
	c.ToolSHA256 = sum
	return &c
}

// socdFor ger var socd-agenten ska skicka loggar och var programmet finns,
// eller nil om socd eller programmet saknas.
func (s *Server) socdFor(dir, file string) *klientapi.Socd {
	if s.Socd == nil {
		return nil
	}
	sum, err := s.fileHash(filepath.Join(dir, file))
	if err != nil {
		return nil
	}
	sd := *s.Socd
	sd.AgentURL = strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + file
	sd.AgentSHA256 = sum
	return &sd
}

func (s *Server) socdCert(w http.ResponseWriter, r *http.Request, c klientapi.Client) {
	var req klientapi.SocdCertRequest
	if !decode(w, r, &req) {
		return
	}
	if s.SignSocd == nil || s.Socd == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "socd finns inte"})
		return
	}
	if _, err := parseCSR(req.CSR); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Namnet bestäms här och inte av datorn, så att en dator inte kan
	// utge sig för att vara en server i socd.
	name := "klient-" + strings.ToLower(c.Hostname)
	resp, err := s.SignSocd(r.Context(), req.CSR, name)
	if err != nil {
		s.log().Error("could not issue a certificate for socd", "name", name, "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.log().Info("certificate for socd issued", "name", name)
	writeJSON(w, http.StatusOK, resp)
}

// AdminHandler är dirigentens API (ömsesidig TLS med dirigentens CA).
// LocalAdminName är det lokala administratörskontot på Windows-datorerna
// (ADR 0016).
const LocalAdminName = "ec-admin"

var validEscrowName = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,40}$`)

// escrow tar emot ett administratörslösenord eller en BitLocker-nyckel.
func (s *Server) escrow(w http.ResponseWriter, r *http.Request, c klientapi.Client) {
	var e klientapi.Escrow
	if !decode(w, r, &e) {
		return
	}
	if (e.Kind != klientapi.EscrowAdmin && e.Kind != klientapi.EscrowBitLocker) || !validEscrowName.MatchString(e.Name) || len(e.Secret) < 8 || len(e.Secret) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltig hemlighet"})
		return
	}
	if err := s.Store.Escrow(c.ID, e); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.log().Info("secret saved", "computer", c.Hostname, "kind", e.Kind, "name", e.Name)
	writeJSON(w, http.StatusOK, map[string]string{})
}

func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/klienter/{id}/hemligheter", func(w http.ResponseWriter, r *http.Request) {
		sec, ok := s.Store.Secrets(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "okänd dator"})
			return
		}
		// Varje visning loggas, så att den syns i socd.
		s.log().Warn("secrets shown", "computer", r.PathValue("id"))
		writeJSON(w, http.StatusOK, sec)
	})
	mux.HandleFunc("GET /v1/klienter", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.Store.Clients())
	})
	mux.HandleFunc("DELETE /v1/klienter/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Revoke(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		s.log().Warn("computer blocked", "id", r.PathValue("id"))
		if s.VPN != nil {
			if err := s.VPN.Delete(r.Context(), r.PathValue("id")); err != nil {
				s.log().Error("could not remove the blocked computer from the VPN", "id", r.PathValue("id"), "error", err)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.Store.Policy())
	})
	mux.HandleFunc("PUT /v1/policy", func(w http.ResponseWriter, r *http.Request) {
		var p klientapi.Policy
		if !decode(w, r, &p) {
			return
		}
		if err := Validate(p); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		if err := s.Store.SetPolicy(p); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.log().Info("new policy for the clients", "packages", len(p.Packages), "registry_values", len(p.Registry))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/miljo", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.Store.Environment())
	})
	mux.HandleFunc("PUT /v1/miljo", func(w http.ResponseWriter, r *http.Request) {
		var e klientapi.Environment
		if !decode(w, r, &e) {
			return
		}
		if err := ValidateEnvironment(e); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		if err := s.Store.SetEnvironment(e); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.log().Info("the network for Mac and Linux changed", "wifi", e.Wifi != nil, "shares", len(e.Shares), "links", len(e.Links))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /v1/paket/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !validPkg.MatchString(name) || name == SocdAgentFile || name == WireGuardMSI || name == CCCPToolFile || validUnixAgent.MatchString(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltigt paketnamn"})
			return
		}
		if err := os.MkdirAll(s.PackageDir, 0o700); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tmp := filepath.Join(s.PackageDir, name+".tmp")
		f, err := os.Create(tmp)
		if err == nil {
			_, err = io.Copy(f, http.MaxBytesReader(w, r.Body, 4<<30))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err == nil {
			err = os.Rename(tmp, filepath.Join(s.PackageDir, name))
		}
		if err != nil {
			_ = os.Remove(tmp)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		sum, _ := s.fileHash(filepath.Join(s.PackageDir, name))
		s.log().Info("package uploaded", "name", name, "sha256", sum)
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "sha256": sum})
	})
	return mux
}

// PKISigner ger SignSocd mot företagets PKI (POST /v1/sign) med en klient
// som har ett klientcertifikat från dirigentens CA.
func PKISigner(client *http.Client, pkiURL string) func(ctx context.Context, csrPEM, name string) (klientapi.SocdCertResponse, error) {
	return func(ctx context.Context, csrPEM, name string) (klientapi.SocdCertResponse, error) {
		body, _ := json.Marshal(pkisvc.SignRequest{CSR: csrPEM, Client: true, ClientName: name, ValidityDays: 825})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(pkiURL, "/")+"/v1/sign", bytes.NewReader(body))
		if err != nil {
			return klientapi.SocdCertResponse{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return klientapi.SocdCertResponse{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return klientapi.SocdCertResponse{}, fmt.Errorf("PKI:n svarade %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		var sr pkisvc.SignResponse
		if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
			return klientapi.SocdCertResponse{}, err
		}
		return klientapi.SocdCertResponse{Certificate: sr.Certificate, CA: sr.CA}, nil
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ogiltig JSON: " + err.Error()})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
