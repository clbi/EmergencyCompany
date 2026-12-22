package mail

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// DKIMSelector is the name of the key that signs outgoing mail.
const DKIMSelector = "ec1"

// Record is a DNS record that mail needs.
type Record struct {
	// Name is fully qualified, without the final dot.
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	// Purpose says why the record is needed.
	Purpose string `json:"purpose"`
}

// RecordConfig is what the records are made from.
type RecordConfig struct {
	Domain string
	// Host is the mail server's name, for example mail.example.com.
	Host string
	// PublicAddress is the IPv4 address the internet reaches the company on.
	// Empty if it is not known.
	PublicAddress string
	// DKIMKey is the private key in PEM format.
	DKIMKey string
	// Relay is true when the mail is sent through another mail server, and
	// SPFInclude the domain that the provider wants in SPF, if it has one.
	Relay      bool
	SPFInclude string
}

// Records are the records to add at the domain's DNS provider. When the
// company's address is not known, the record for Host has no value.
func Records(c RecordConfig) ([]Record, error) {
	pub, err := dkimPublic(c.DKIMKey)
	if err != nil {
		return nil, err
	}
	host := Record{Name: c.Host, Type: "A", Value: c.PublicAddress, Purpose: "Where the mail server is"}
	spf := Record{Name: c.Domain, Type: "TXT", Value: "v=spf1 mx -all", Purpose: "SPF: only this server may send for the domain"}
	switch {
	case c.Relay && c.SPFInclude != "":
		spf.Value, spf.Purpose = "v=spf1 mx include:"+c.SPFInclude+" -all", "SPF: only this server and the relay may send for the domain"
	case c.Relay:
		// The relay's addresses are not known here. The signature still proves
		// that the mail is genuine, so receivers must not refuse it for SPF.
		spf.Value, spf.Purpose = "v=spf1 mx ~all", "SPF: this server sends for the domain. Add what the relay's provider says about SPF."
	}
	return []Record{
		host,
		{Name: c.Domain, Type: "MX", Value: "10 " + c.Host, Purpose: "Mail to the company is sent here"},
		spf,
		{Name: DKIMSelector + "._domainkey." + c.Domain, Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + pub, Purpose: "DKIM: the key that proves that the mail is genuine"},
		{Name: "_dmarc." + c.Domain, Type: "TXT", Value: "v=DMARC1; p=quarantine", Purpose: "DMARC: mail that fails both checks is treated as spam"},
	}, nil
}

func dkimPublic(key string) (string, error) {
	b, _ := pem.Decode([]byte(key))
	if b == nil {
		return "", errors.New("the DKIM key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return "", fmt.Errorf("the DKIM key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("the DKIM key is not RSA")
	}
	der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// ZoneValue is the value as written in a zone file: names end with a dot and
// a text longer than 255 characters is divided.
func (r Record) ZoneValue() string {
	switch r.Type {
	case "MX":
		return r.Value + "."
	case "TXT":
		var parts []string
		v := r.Value
		for len(v) > 255 {
			parts, v = append(parts, `"`+v[:255]+`"`), v[255:]
		}
		return strings.Join(append(parts, `"`+v+`"`), " ")
	}
	return r.Value
}
