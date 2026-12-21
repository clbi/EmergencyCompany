package pairing

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

// MaxAttempts is the number of wrong codes before the host changes code.
const MaxAttempts = 5

// Host is the host's side of the pairing.
type Host struct {
	// Dir is the directory where ca.crt, vard.crt and vard.key are saved.
	Dir      string
	Hostname string
	Log      *slog.Logger
	// OnCode is called with the code to show to the technician, also when it changes.
	OnCode func(code string)

	mu       sync.Mutex
	code     string
	nonce    string
	key      *ecdsa.PrivateKey
	csrPEM   string
	attempts int
	done     chan struct{}
}

// Paired says whether the host already has certificates from a conductor.
func Paired(dir string) bool {
	for _, f := range []string{"ca.crt", "vard.crt", "vard.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return false
		}
	}
	return true
}

func (h *Host) newCode() {
	h.code = NewCode()
	h.attempts = 0
	if h.OnCode != nil {
		h.OnCode(h.code)
	}
}

// Run listens on addr until the host is paired or ctx is cancelled.
func (h *Host) Run(ctx context.Context, addr string) error {
	if h.Log == nil {
		h.Log = slog.New(slog.DiscardHandler)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: h.Hostname},
	}, key)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.key = key
	h.csrPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	h.done = make(chan struct{})
	h.newCode()
	h.mu.Unlock()

	tmp, err := selfSigned(h.Hostname)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /pair/hello", h.hello)
	mux.HandleFunc("POST /pair/complete", h.complete)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{tmp}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	h.Log.Info("waiting for pairing", "address", ln.Addr().String())

	var runErr error
	select {
	case <-ctx.Done():
		runErr = ctx.Err()
	case <-h.done:
		h.Log.Info("the host is paired")
	case err := <-errc:
		runErr = err
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	return runErr
}

func (h *Host) hello(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h.nonce = hex.EncodeToString(b)
	writeJSON(w, http.StatusOK, Hello{Hostname: h.Hostname, Nonce: h.nonce, CSR: h.csrPEM})
}

func (h *Host) complete(w http.ResponseWriter, r *http.Request) {
	var c Complete
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&c); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the host is already paired"})
		return
	default:
	}
	if h.nonce == "" || c.Nonce != h.nonce || !macEqual(c.MAC, mac(h.code, "dirigent", h.nonce, h.csrPEM, c.CA, c.Cert)) {
		h.nonce = "" // each nonce may only be used once
		h.attempts++
		h.Log.Warn("wrong pairing code", "from", r.RemoteAddr, "attempts", h.attempts)
		if h.attempts >= MaxAttempts {
			h.newCode()
			h.Log.Warn("too many wrong attempts, a new code is shown")
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "wrong code"})
		return
	}
	if err := h.save(c); err != nil {
		h.Log.Error("could not save the certificate", "error", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, Completed{MAC: mac(h.code, "vard", h.nonce, c.Cert)})
	close(h.done)
}

func (h *Host) save(c Complete) error {
	ca, err := pki.DecodeCert([]byte(c.CA))
	if err != nil {
		return err
	}
	cert, err := pki.DecodeCert([]byte(c.Cert))
	if err != nil {
		return err
	}
	// The certificate must be issued by the CA and belong to our key.
	if _, err := cert.Verify(x509.VerifyOptions{Roots: (&pki.CA{Cert: ca}).Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return errors.New("the certificate is not issued by the CA")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&h.key.PublicKey) {
		return errors.New("the certificate does not belong to the host's key")
	}
	if err := pki.SaveKeyPair(h.Dir, "vard", cert, h.key); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(h.Dir, "ca.crt"), pki.EncodeCert(ca), 0o644)
}

func selfSigned(name string) (tls.Certificate, error) {
	ca, err := pki.NewCA(name + "-parning")
	if err != nil {
		return tls.Certificate{}, err
	}
	return ca.IssueKeyPair(name, pki.Server, []string{name}, 24*time.Hour)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
