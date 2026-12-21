package pairing

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/pki"
)

// ErrWrongCode means the code did not match.
var ErrWrongCode = errors.New("wrong code")

// Result is a successful pairing.
type Result struct {
	Hostname    string
	Fingerprint string // the host's certificate
}

// Pair pairs the host at addr (host:port) with the conductor's CA, using the code
// the technician read off the host's screen. The host's address and name are put in
// the certificate.
func Pair(ctx context.Context, ca *pki.CA, addr, code string) (Result, error) {
	return PairAs(ctx, ca, addr, code, nil)
}

// PairAs is Pair, with more names or addresses in the host's certificate.
// When the conductor pairs over 127.0.0.1 with the host on the same machine
// (ADR 0023), the certificate must also be valid for the machine's address
// in the company network, where the conductor then reaches the host
// agent's API.
func PairAs(ctx context.Context, ca *pki.CA, addr, code string, names []string) (Result, error) {
	// The transport is not authenticated; authenticity comes from HMAC with the code.
	cl := &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}, //nolint:gosec // se paketdokumentationen
	}
	var hello Hello
	if err := call(ctx, cl, http.MethodGet, "https://"+addr+"/pair/hello", nil, &hello); err != nil {
		return Result{}, err
	}
	blk, _ := pem.Decode([]byte(hello.CSR))
	if blk == nil {
		return Result{}, errors.New("the host sent no certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return Result{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return Result{}, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Result{}, err
	}
	cert, err := ca.Issue(csr.PublicKey, hello.Hostname, pki.Server, append([]string{host, hello.Hostname}, names...), 5*365*24*time.Hour)
	if err != nil {
		return Result{}, err
	}
	caPEM, certPEM := string(pki.EncodeCert(ca.Cert)), string(pki.EncodeCert(cert))
	req := Complete{Nonce: hello.Nonce, CA: caPEM, Cert: certPEM, MAC: mac(code, "dirigent", hello.Nonce, hello.CSR, caPEM, certPEM)}
	var done Completed
	if err := call(ctx, cl, http.MethodPost, "https://"+addr+"/pair/complete", req, &done); err != nil {
		return Result{}, err
	}
	if !macEqual(done.MAC, mac(code, "vard", hello.Nonce, certPEM)) {
		return Result{}, errors.New("the host could not prove that it knows the code")
	}
	return Result{Hostname: hello.Hostname, Fingerprint: pki.Fingerprint(cert)}, nil
}

func call(ctx context.Context, cl *http.Client, method, url string, in, out any) error {
	var body *bytes.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the host: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(resp.Body).Decode(out)
	case http.StatusForbidden:
		return ErrWrongCode
	default:
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
}
