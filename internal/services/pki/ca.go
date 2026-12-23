// Package pki is the company's certificate authority. It is separate from
// the conductor's internal CA (which is only used between conductor and hosts) and
// issues certificates for the company's services and computers:
//
//   - The conductor requests certificates via an admin API over mutual TLS.
//   - Apps and servers can fetch and renew certificates themselves with ACME
//     (RFC 8555, the http-01 challenge), as with Let's Encrypt.
//   - The computers fetch the CA certificate from /ca.crt and trust it.
//
// Only names in the company's domain and addresses in the company network are accepted.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Policy decides which names may be in certificates.
type Policy struct {
	// Domain is the company's domain; the name itself and all subdomains are accepted.
	Domain string
	// Networks are networks whose addresses are accepted as IP names.
	Networks []netip.Prefix
}

// Check checks a DNS name or an IP address.
func (p Policy) Check(name string) error {
	if a, err := netip.ParseAddr(name); err == nil {
		for _, n := range p.Networks {
			if n.Contains(a) {
				return nil
			}
		}
		return fmt.Errorf("the address %s is not in the company network", name)
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	d := strings.ToLower(p.Domain)
	if d != "" && (n == d || strings.HasSuffix(n, "."+d)) && validDNS(n) {
		return nil
	}
	return fmt.Errorf("the name %q is not under %s", name, p.Domain)
}

func validDNS(n string) bool {
	if len(n) > 253 {
		return false
	}
	for i, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label == "*" && i == 0 {
			continue
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// CA is the certificate authority.
type CA struct {
	Cert   *x509.Certificate
	key    crypto.Signer
	Policy Policy
}

// LoadOrCreate reads the CA from dir, or creates a new one with the name name.
func LoadOrCreate(dir, name string, policy Policy) (*CA, error) {
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	crtPEM, err := os.ReadFile(crtPath)
	if errors.Is(err, fs.ErrNotExist) {
		return create(crtPath, keyPath, name, policy)
	}
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(crtPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("the CA files are damaged")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if !permits(cert, policy.Networks) {
		// The company network has changed. The certificate is issued again with the
		// same key and name, so that what it has issued stays valid.
		tmpl := template(cert.Subject, policy)
		if cert, err = selfSign(crtPath, tmpl, key); err != nil {
			return nil, err
		}
	}
	return &CA{Cert: cert, key: key, Policy: policy}, nil
}

// permits says whether the CA certificate allows addresses in all the networks.
func permits(ca *x509.Certificate, networks []netip.Prefix) bool {
	for _, n := range networks {
		if n.Addr().Is4() && !slices.ContainsFunc(ca.PermittedIPRanges, func(r *net.IPNet) bool {
			ones, bits := r.Mask.Size()
			return bits == 32 && ones <= n.Bits() && r.Contains(n.Masked().Addr().AsSlice())
		}) {
			return false
		}
	}
	return true
}

func create(crtPath, keyPath, name string, policy Policy) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	cert, err := selfSign(crtPath, template(pkix.Name{CommonName: name, Organization: []string{name}}, policy), key)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key, Policy: policy}, nil
}

// template is the CA certificate for the policy.
func template(subject pkix.Name, policy Policy) *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	// Name constraints mean that the CA cannot be used for others' domains,
	// even if the key were to leak.
	if policy.Domain != "" {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = []string{policy.Domain}
		for _, n := range policy.Networks {
			if n.Addr().Is4() {
				tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: n.Masked().Addr().AsSlice(), Mask: net.CIDRMask(n.Bits(), 32)})
			}
		}
	}
	return tmpl
}

// selfSign issues the CA certificate and saves it. The file is replaced in one
// go, since a CA without its certificate would be created anew.
func selfSign(path string, tmpl *x509.Certificate, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path+".new", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// PEM is the CA certificate in PEM format.
func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// MaxValidity is the longest validity for issued certificates.
const MaxValidity = 398 * 24 * time.Hour

// Sign issues a server certificate for a CSR. The names are taken from the CSR's
// SAN (and CN if SAN is missing) and must follow the policy. names, if given,
// must correspond exactly to the names that may be issued (the ACME order).
func (ca *CA) Sign(csr *x509.CertificateRequest, validity time.Duration, names []string) (*x509.Certificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the CSR's signature does not match: %w", err)
	}
	dns := csr.DNSNames
	ips := csr.IPAddresses
	if len(dns) == 0 && len(ips) == 0 && csr.Subject.CommonName != "" {
		dns = []string{csr.Subject.CommonName}
	}
	var all []string
	for _, d := range dns {
		all = append(all, strings.ToLower(d))
	}
	for _, ip := range ips {
		all = append(all, ip.String())
	}
	if len(all) == 0 {
		return nil, errors.New("the CSR has no name")
	}
	for _, n := range all {
		if err := ca.Policy.Check(n); err != nil {
			return nil, err
		}
	}
	if names != nil && !sameSet(all, names) {
		return nil, errors.New("the CSR's names do not match the order")
	}
	if validity <= 0 || validity > MaxValidity {
		validity = 90 * 24 * time.Hour
	}
	now := time.Now()
	notAfter := now.Add(validity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	cn := ""
	if len(dns) > 0 {
		cn = dns[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment // RSA keys in TLS 1.2
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// SignClient issues a client certificate (for EAP-TLS or VPN) with
// commonName as the only name. The CSR's own names are not used.
func (ca *CA) SignClient(csr *x509.CertificateRequest, commonName string, validity time.Duration) (*x509.Certificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the CSR's signature does not match: %w", err)
	}
	if commonName == "" || len(commonName) > 64 || strings.ContainsAny(commonName, ",=+<>#;\\\"") {
		return nil, fmt.Errorf("invalid name %q", commonName)
	}
	if validity <= 0 || validity > MaxValidity {
		validity = 365 * 24 * time.Hour
	}
	now := time.Now()
	notAfter := now.Add(validity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: commonName, Organization: ca.Cert.Subject.Organization},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, x := range a {
		m[strings.ToLower(x)]++
	}
	for _, x := range b {
		m[strings.ToLower(x)]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}
