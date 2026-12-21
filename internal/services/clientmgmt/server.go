package clientmgmt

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

	"github.com/clbi/emergencycompany/internal/clientapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt/hardening"
	pkisvc "github.com/clbi/emergencycompany/internal/services/pki"
	"github.com/clbi/emergencycompany/internal/version"
)

// AgentFile is the client agent's name among the built-in files.
const AgentFile = "ec-klient.exe"

// SocdAgentFile is socd-agent for Windows among the built-in files.
const SocdAgentFile = "socd-agent.exe"

// WireGuardMSI is WireGuard for Windows among the built-in files. The Windows
// computers need it for their VPN tunnel (ADR 0018).
const WireGuardMSI = "wireguard-amd64.msi"

// WireGuardExe is where WireGuard for Windows is installed.
const WireGuardExe = `C:\Program Files\WireGuard\wireguard.exe`

// CCCPToolFile is the audit tool the computers fetch (ADR 0017).
const CCCPToolFile = "wincompliance-tool.zip"

// Server is client management's HTTP parts.
type Server struct {
	Store *Store
	// CA issues the agents' client certificates.
	CA *pki.CA
	// BaseURL is client management's address, for example https://klient.exempel.se.
	BaseURL string
	// Token is the installation token that setup.ps1 gives the agent.
	Token string
	// CompanyCA is the company CA (PEM), which setup.ps1 installs.
	CompanyCA []byte
	// BuiltinDir has ec-klient.exe and socd-agent.exe.
	BuiltinDir string
	// UnixDir has ec-klient-<os>-<arch> and socd-agent-<os>-<arch> for Mac
	// and Linux (ADR 0015).
	UnixDir string
	// PackageDir has uploaded packages.
	PackageDir string
	// Socd is where the computers should send logs, or nil.
	Socd *clientapi.Socd
	// CCCP is the CCCP server and its registration token, or nil.
	CCCP *clientapi.CCCP
	// CCCPTool is the audit tool (zip) that the computers get.
	CCCPTool string
	// Chat is the company chat, which the chat program is installed and set up
	// for on all computers, or nil.
	Chat *clientapi.Chat
	// SignSocd issues a client certificate for socd from the company PKI.
	SignSocd func(ctx context.Context, csrPEM, name string) (clientapi.SocdCertResponse, error)
	// VPN adds the computers to the VPN, or nil (ADR 0018). VPNDomain is
	// the company's domain and IP client management's LAN address, by which the computers
	// recognise the office.
	VPN       VPNService
	VPNDomain string
	IP        string
	Log       *slog.Logger

	mu     sync.Mutex
	hashes map[string]string // path -> sha256, with mtime
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

var validHostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

// fileHash gives the SHA-256 for a file, and remembers it until the file changes.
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

// packages gives uploaded packages (name -> SHA-256).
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

// SetupScript is setup.ps1, which the answer file fetches and runs in specialize.
// The answer files have its SHA-256, also on USB sticks (ADR 0030), so it must
// stay the same when the client agent is updated: it fetches the agent's
// checksum over HTTPS, which the company CA in the script vouches for.
func (s *Server) SetupScript() ([]byte, error) {
	if _, err := os.Stat(filepath.Join(s.BuiltinDir, AgentFile)); err != nil {
		return nil, fmt.Errorf("the client agent is missing: %w", err)
	}
	var buf bytes.Buffer
	err := setupTmpl.Execute(&buf, map[string]string{
		"CA": strings.TrimSpace(string(s.CompanyCA)), "URL": s.BaseURL, "Token": s.Token,
		"AgentURL": strings.TrimRight(s.BaseURL, "/") + "/agent/" + AgentFile,
	})
	return bytes.ReplaceAll(buf.Bytes(), []byte("\n"), []byte("\r\n")), err
}

var setupTmpl = template.Must(template.New("setup").Parse(`# Created by EmergencyCompany's client management. Runs as SYSTEM when Windows
# is installed: installs the company CA and the client agent.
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
  try {
    $sum = (Invoke-RestMethod -UseBasicParsing -Uri '{{.AgentURL}}.sha256').Trim()
    Invoke-WebRequest -UseBasicParsing -Uri '{{.AgentURL}}' -OutFile $exe
    break
  } catch { Start-Sleep -Seconds 10 }
}
if (-not $sum -or (Get-FileHash -Algorithm SHA256 $exe).Hash -ne $sum) { throw 'wrong checksum for ec-klient.exe' }
& $exe install -server '{{.URL}}' -token '{{.Token}}'
if ($LASTEXITCODE -ne 0) { throw "ec-klient install: $LASTEXITCODE" }
Stop-Transcript | Out-Null
`))

// PublicHandler is what is reachable without a client certificate, also over HTTP:
// the start page for users' own devices, setup.ps1, the company CA and the client agent.
func (s *Server) PublicHandler() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.startPage)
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
	mux.HandleFunc("GET /agent/"+AgentFile+".sha256", func(w http.ResponseWriter, _ *http.Request) {
		sum, err := s.fileHash(filepath.Join(s.BuiltinDir, AgentFile))
		if err != nil {
			http.Error(w, "the client agent is missing", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, strings.ToUpper(sum)+"\n")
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
	mobileConfig := func(w http.ResponseWriter, _ *http.Request) {
		b, err := s.MobileConfig()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="company.mobileconfig"`)
		_, _ = w.Write(b)
	}
	mux.HandleFunc("GET /company.mobileconfig", mobileConfig)
	// The name from before everything became English, for links already handed out.
	mux.HandleFunc("GET /foretaget.mobileconfig", mobileConfig)
	return mux
}

// Handler is the HTTPS API for the agents.
func (s *Server) Handler() http.Handler {
	mux := s.PublicHandler()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/checkin", s.agent(s.checkin))
	mux.HandleFunc("POST /v1/socd-cert", s.agent(s.socdCert))
	mux.HandleFunc("POST /v1/escrow", s.agent(s.escrow))
	mux.HandleFunc("GET /v1/paket/{name}", s.agent(func(w http.ResponseWriter, r *http.Request, _ clientapi.Client) {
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
	var req clientapi.EnrollRequest
	if !decode(w, r, &req) {
		return
	}
	if s.Token == "" || req.Token != s.Token {
		s.log().Warn("registration with wrong token", "name", req.Hostname, "from", r.RemoteAddr)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "wrong installation token"})
		return
	}
	if !validHostname.MatchString(req.Hostname) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid computer name"})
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
	writeJSON(w, http.StatusOK, clientapi.EnrollResponse{ID: id, Certificate: string(pki.EncodeCert(cert)), CA: string(pki.EncodeCert(s.CA.Cert))})
}

func parseCSR(p string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr missing")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid csr: %w", err)
	}
	return csr, nil
}

// agent requires a client certificate from client management's CA for a computer
// that has not been blocked.
func (s *Server) agent(next func(http.ResponseWriter, *http.Request, clientapi.Client)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "client certificate required"})
			return
		}
		if _, err := r.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: s.CA.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown client certificate"})
			return
		}
		c, ok := s.Store.Get(r.TLS.PeerCertificates[0].Subject.CommonName)
		if !ok || c.Revoked {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "the computer is blocked or unknown"})
			return
		}
		next(w, r, c)
	}
}

func (s *Server) checkin(w http.ResponseWriter, r *http.Request, c clientapi.Client) {
	var rep clientapi.Report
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
	platform := clientapi.PlatformOf(rep)
	var in clientapi.Instructions
	switch {
	case platform == clientapi.Windows:
		in = Instructions(s.Store.Policy(), s.BaseURL, s.packages(), s.socdFor(s.BuiltinDir, SocdAgentFile))
	case (platform != clientapi.Darwin && platform != clientapi.Linux) || (rep.Arch != "amd64" && rep.Arch != "arm64"):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown platform " + platform + "/" + rep.Arch})
		return
	default:
		socd := s.socdFor(s.UnixDir, "socd-agent-"+platform+"-"+rep.Arch)
		in = UnixInstructions(s.Store.Policy(), s.Store.Environment(), platform, string(s.CompanyCA), s.BaseURL, s.packages(), socd)
	}
	in.Hardening = hardening.For(platform)
	in.CCCP = s.cccp()
	if platform == clientapi.Windows {
		in.LocalAdmin = &clientapi.LocalAdmin{Name: LocalAdminName, RotateDays: 30}
		in.BitLocker = true
	}
	in.VPN = s.vpnFor(r.Context(), c, rep)
	if in.VPN != nil && platform == clientapi.Windows {
		if p := s.wireguardPackage(); p != nil {
			in.Packages = append([]clientapi.Package{*p}, in.Packages...)
		}
	}
	if s.Chat != nil {
		if p := s.chatPackage(rep); p != nil {
			in.Packages = append(in.Packages, *p)
		}
		if platform == clientapi.Windows {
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

// wireguardPackage is WireGuard for Windows as a package, or nil if the file
// is missing. DO_NOT_LAUNCH prevents the program from opening for the user.
func (s *Server) wireguardPackage() *clientapi.Package {
	sum, err := s.fileHash(filepath.Join(s.BuiltinDir, WireGuardMSI))
	if err != nil {
		return nil
	}
	return &clientapi.Package{Name: WireGuardMSI, Platform: clientapi.Windows, SHA256: sum,
		URL: strings.TrimRight(s.BaseURL, "/") + "/v1/paket/" + WireGuardMSI, Args: []string{"DO_NOT_LAUNCH=1"}, DetectFile: WireGuardExe}
}

// agentFor gives the client agent for the platform, with the same version as
// client management (they are built together), or nil if it is missing or
// is a development build (ADR 0021).
func (s *Server) agentFor(platform, arch string) *clientapi.AgentUpdate {
	if version.Version == "" || version.Version == "dev" {
		return nil
	}
	file, p := AgentFile, filepath.Join(s.BuiltinDir, AgentFile)
	if platform != clientapi.Windows {
		file = "ec-klient-" + platform + "-" + arch
		p = filepath.Join(s.UnixDir, file)
	}
	sum, err := s.fileHash(p)
	if err != nil {
		return nil
	}
	return &clientapi.AgentUpdate{Version: version.Version, URL: strings.TrimRight(s.BaseURL, "/") + "/agent/" + file, SHA256: sum}
}

// cccp gives the CCCP server and where the tool is, or nil if the server or
// the tool is missing.
func (s *Server) cccp() *clientapi.CCCP {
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

// socdFor gives where the socd agent should send logs and where the program is,
// or nil if socd or the program is missing.
func (s *Server) socdFor(dir, file string) *clientapi.Socd {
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

func (s *Server) socdCert(w http.ResponseWriter, r *http.Request, c clientapi.Client) {
	var req clientapi.SocdCertRequest
	if !decode(w, r, &req) {
		return
	}
	if s.SignSocd == nil || s.Socd == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "socd does not exist"})
		return
	}
	if _, err := parseCSR(req.CSR); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// The name is decided here and not by the computer, so that a computer cannot
	// pretend to be a server in socd.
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

// AdminHandler is the conductor's API (mutual TLS with the conductor's CA).
// LocalAdminName is the local administrator account on the Windows computers
// (ADR 0016).
const LocalAdminName = "ec-admin"

var validEscrowName = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,40}$`)

// escrow receives an administrator password or a BitLocker key.
func (s *Server) escrow(w http.ResponseWriter, r *http.Request, c clientapi.Client) {
	var e clientapi.Escrow
	if !decode(w, r, &e) {
		return
	}
	if (e.Kind != clientapi.EscrowAdmin && e.Kind != clientapi.EscrowBitLocker) || !validEscrowName.MatchString(e.Name) || len(e.Secret) < 8 || len(e.Secret) > 200 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret"})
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
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown computer"})
			return
		}
		// Every view is logged, so that it shows in socd.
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
		var p clientapi.Policy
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
		var e clientapi.Environment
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
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid package name"})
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

// PKISigner gives SignSocd against the company PKI (POST /v1/sign) with a client
// that has a client certificate from the conductor's CA.
func PKISigner(client *http.Client, pkiURL string) func(ctx context.Context, csrPEM, name string) (clientapi.SocdCertResponse, error) {
	return func(ctx context.Context, csrPEM, name string) (clientapi.SocdCertResponse, error) {
		body, _ := json.Marshal(pkisvc.SignRequest{CSR: csrPEM, Client: true, ClientName: name, ValidityDays: 825})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(pkiURL, "/")+"/v1/sign", bytes.NewReader(body))
		if err != nil {
			return clientapi.SocdCertResponse{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return clientapi.SocdCertResponse{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return clientapi.SocdCertResponse{}, fmt.Errorf("the PKI answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		var sr pkisvc.SignResponse
		if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
			return clientapi.SocdCertResponse{}, err
		}
		return clientapi.SocdCertResponse{Certificate: sr.Certificate, CA: sr.CA}, nil
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
