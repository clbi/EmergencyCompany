package intake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Code is what a collector needs to send packages. The conductor shows it as
// one line of text (String) that is pasted into the guide in ec-export.
type Code struct {
	// Addr is host:port as seen from the collector.
	Addr string `json:"addr"`
	// Fingerprint is the SHA-256 of the receiver's certificate, in hex.
	Fingerprint string `json:"fingerprint"`
	Token       string `json:"token"`
}

const codePrefix = "ec-intake-1."

func (c Code) String() string {
	b, _ := json.Marshal(c)
	return codePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseCode reads a code from String.
func ParseCode(s string) (Code, error) {
	bad := errors.New("the code from the conductor's Export package page is not complete")
	rest, ok := strings.CutPrefix(strings.Join(strings.Fields(s), ""), codePrefix)
	if !ok {
		return Code{}, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return Code{}, bad
	}
	var c Code
	if json.Unmarshal(b, &c) != nil || c.Token == "" || len(c.Fingerprint) != 64 {
		return Code{}, bad
	}
	if _, _, err := net.SplitHostPort(c.Addr); err != nil {
		return Code{}, bad
	}
	return c, nil
}

// Send sends a package. The receiver is recognised by its certificate, so no
// CA has to be installed on the collector's computer.
func (c Code) Send(ctx context.Context, name string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+c.Addr+"/v1/packages/"+name, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	res, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: pinned(c.Fingerprint), DisableKeepAlives: true, Proxy: http.ProxyFromEnvironment},
		Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("the receiver answered %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// pinned accepts only the certificate with the fingerprint.
func pinned(fingerprint string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, //nolint:gosec // the certificate itself is compared below
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || Fingerprint(s.PeerCertificates[0]) != fingerprint {
				return errors.New("the receiver has another certificate than the one in the code")
			}
			return nil
		}}
}

// Admin is the conductor's way to the received packages.
type Admin struct {
	// Addr is host:port in the company network.
	Addr string
	// Fingerprint is the receiver's certificate, as in Code.
	Fingerprint string
	// Certificates has the conductor's client certificate.
	Certificates []tls.Certificate
}

// List gives the received packages, newest first.
func (a Admin) List(ctx context.Context) ([]Package, error) {
	b, err := a.get(ctx, "", 1<<20)
	if err != nil {
		return nil, err
	}
	var list []Package
	return list, json.Unmarshal(b, &list)
}

// Get fetches a package.
func (a Admin) Get(ctx context.Context, name string) ([]byte, error) {
	return a.get(ctx, "/"+url.PathEscape(name), maxSealed)
}

func (a Admin) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Addr+"/v1/packages"+path, nil)
	if err != nil {
		return nil, err
	}
	tc := pinned(a.Fingerprint)
	tc.Certificates = a.Certificates
	res, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNotFound {
		return nil, fs.ErrNotExist
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the receiver answered %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("the answer from the receiver is too large")
	}
	return b, err
}

// Fingerprint is the certificate's SHA-256 in hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
