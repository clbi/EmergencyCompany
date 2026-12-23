// Package pairing pairs a host with a conductor.
//
// An unpaired host shows a six-digit code on its screen, announces itself on the
// local network and listens on a pairing port. The technician enters the code in
// the conductor's GUI. The conductor fetches the host's certificate request, signs it
// with its CA and sends back the certificate together with the CA. Both
// sides prove that they know the code with HMAC over everything exchanged, so
// neither a fake conductor nor a fake host can get in. The transport is
// TLS with a temporary certificate; authenticity comes from the code.
package pairing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
)

// Ports used for pairing.
const (
	// PairPort is the host's pairing port (TCP).
	PairPort = 7444
	// AnnouncePort is the port where hosts announce themselves (UDP broadcast).
	AnnouncePort = 7445
	// APIPort is the host agent's API port after pairing.
	APIPort = 7443
)

// Hello is the host's answer to GET /pair/hello.
type Hello struct {
	Hostname string `json:"hostname"`
	Nonce    string `json:"nonce"`
	CSR      string `json:"csr"` // PEM
}

// Complete is sent by the conductor in POST /pair/complete.
type Complete struct {
	Nonce string `json:"nonce"`
	CA    string `json:"ca"`   // PEM
	Cert  string `json:"cert"` // PEM, the host's server certificate
	MAC   string `json:"mac"`  // HMAC(kod, "dirigent"|nonce|csr|ca|cert)
}

// Completed is the host's answer to a successful pairing.
type Completed struct {
	MAC string `json:"mac"` // HMAC(kod, "vard"|nonce|cert)
}

// Announcement is sent as UDP broadcast by unpaired hosts.
type Announcement struct {
	Service  string `json:"service"` // alltid "emergencycompany-vard"
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	// Paired means that the host is already paired and only says which address
	// it has, so that the conductor finds it after a change (ADR 0036).
	Paired bool `json:"paired,omitempty"`
}

// AnnounceService identifies announcements from hosts.
const AnnounceService = "emergencycompany-vard"

// NewCode creates a random six-digit code.
func NewCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func mac(code string, parts ...string) string {
	h := hmac.New(sha256.New, []byte(code))
	for _, p := range parts {
		// Length prefix so that the boundaries between the parts cannot be moved.
		_, _ = fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func macEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
