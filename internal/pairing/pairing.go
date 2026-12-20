// Package pairing parar ihop en värd med en dirigent.
//
// En oparad värd visar en sexsiffrig kod på sin skärm, annonserar sig på det
// lokala nätet och lyssnar på en parningsport. Teknikern skriver in koden i
// dirigentens GUI. Dirigenten hämtar värdens certifikatbegäran, signerar den
// med sin CA och skickar tillbaka certifikatet tillsammans med CA:n. Båda
// sidor bevisar att de känner till koden med HMAC över allt som utväxlats, så
// varken en falsk dirigent eller en falsk värd kan ta sig in. Transporten är
// TLS med ett tillfälligt certifikat; äktheten kommer från koden.
package pairing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
)

// Portar som används vid parning.
const (
	// PairPort är värdens parningsport (TCP).
	PairPort = 7444
	// AnnouncePort är porten där värdar annonserar sig (UDP-broadcast).
	AnnouncePort = 7445
	// APIPort är värdagentens API-port efter parning.
	APIPort = 7443
)

// Hello är värdens svar på GET /pair/hello.
type Hello struct {
	Hostname string `json:"hostname"`
	Nonce    string `json:"nonce"`
	CSR      string `json:"csr"` // PEM
}

// Complete skickas av dirigenten i POST /pair/complete.
type Complete struct {
	Nonce string `json:"nonce"`
	CA    string `json:"ca"`   // PEM
	Cert  string `json:"cert"` // PEM, värdens servercertifikat
	MAC   string `json:"mac"`  // HMAC(kod, "dirigent"|nonce|csr|ca|cert)
}

// Completed är värdens svar på en lyckad parning.
type Completed struct {
	MAC string `json:"mac"` // HMAC(kod, "vard"|nonce|cert)
}

// Announcement skickas som UDP-broadcast av oparade värdar.
type Announcement struct {
	Service  string `json:"service"` // alltid "emergencycompany-vard"
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
}

// AnnounceService identifierar annonser från värdar.
const AnnounceService = "emergencycompany-vard"

// NewCode skapar en slumpmässig sexsiffrig kod.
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
		// Längdprefix så att gränserna mellan delarna inte kan flyttas.
		_, _ = fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func macEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
