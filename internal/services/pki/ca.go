// Package pki är företagets certifikatutfärdare. Den är skild från
// dirigentens interna CA (som bara används mellan dirigent och värdar) och
// utfärdar certifikat för företagets tjänster och datorer:
//
//   - Dirigenten begär certifikat via ett admin-API över ömsesidig TLS.
//   - Appar och servrar kan hämta och förnya certifikat själva med ACME
//     (RFC 8555, utmaningen http-01), som med Let's Encrypt.
//   - Datorerna hämtar CA-certifikatet från /ca.crt och litar på det.
//
// Bara namn i företagets domän och adresser i företagets nät godtas.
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
	"strings"
	"time"
)

// Policy avgör vilka namn som får finnas i certifikat.
type Policy struct {
	// Domain är företagets domän; namnet självt och alla underdomäner godtas.
	Domain string
	// Networks är nät vars adresser godtas som IP-namn.
	Networks []netip.Prefix
}

// Check kontrollerar ett DNS-namn eller en IP-adress.
func (p Policy) Check(name string) error {
	if a, err := netip.ParseAddr(name); err == nil {
		for _, n := range p.Networks {
			if n.Contains(a) {
				return nil
			}
		}
		return fmt.Errorf("adressen %s ligger inte i företagets nät", name)
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	d := strings.ToLower(p.Domain)
	if d != "" && (n == d || strings.HasSuffix(n, "."+d)) && validDNS(n) {
		return nil
	}
	return fmt.Errorf("namnet %q ligger inte under %s", name, p.Domain)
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

// CA är certifikatutfärdaren.
type CA struct {
	Cert   *x509.Certificate
	key    crypto.Signer
	Policy Policy
}

// LoadOrCreate läser CA:n från dir, eller skapar en ny med namnet name.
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
		return nil, errors.New("CA-filerna är skadade")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key, Policy: policy}, nil
}

func create(crtPath, keyPath, name string, policy Policy) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: name, Organization: []string{name}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	// Namnbegränsningar gör att CA:n inte kan användas för andras domäner,
	// även om nyckeln skulle läcka.
	if policy.Domain != "" {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = []string{policy.Domain}
		for _, n := range policy.Networks {
			if n.Addr().Is4() {
				tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: n.Masked().Addr().AsSlice(), Mask: net.CIDRMask(n.Bits(), 32)})
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key, Policy: policy}, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// PEM är CA-certifikatet i PEM-format.
func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

// MaxValidity är längsta giltighetstid för utfärdade certifikat.
const MaxValidity = 398 * 24 * time.Hour

// Sign utfärdar ett servercertifikat för en CSR. Namnen tas från CSR:ens
// SAN (och CN om SAN saknas) och måste följa policyn. names, om angivet,
// måste motsvara exakt de namn som får utfärdas (ACME-ordern).
func (ca *CA) Sign(csr *x509.CertificateRequest, validity time.Duration, names []string) (*x509.Certificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR:ens signatur stämmer inte: %w", err)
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
		return nil, errors.New("CSR:en saknar namn")
	}
	for _, n := range all {
		if err := ca.Policy.Check(n); err != nil {
			return nil, err
		}
	}
	if names != nil && !sameSet(all, names) {
		return nil, errors.New("CSR:ens namn stämmer inte med ordern")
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
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment // RSA-nycklar i TLS 1.2
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// SignClient utfärdar ett klientcertifikat (för EAP-TLS eller VPN) med
// commonName som enda namn. CSR:ens egna namn används inte.
func (ca *CA) SignClient(csr *x509.CertificateRequest, commonName string, validity time.Duration) (*x509.Certificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR:ens signatur stämmer inte: %w", err)
	}
	if commonName == "" || len(commonName) > 64 || strings.ContainsAny(commonName, ",=+<>#;\\\"") {
		return nil, fmt.Errorf("ogiltigt namn %q", commonName)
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
