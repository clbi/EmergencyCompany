package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// jws is an ACME request: flattened JSON JWS (RFC 7515, RFC 8555 6.2).
type jws struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

type protectedHeader struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	Kid   string          `json:"kid,omitempty"`
}

var b64 = base64.RawURLEncoding

func (j jwk) publicKey() (crypto.PublicKey, error) {
	switch j.Kty {
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("the curve %q is not supported", j.Crv)
		}
		x, err1 := b64.DecodeString(j.X)
		y, err2 := b64.DecodeString(j.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("invalid EC key")
		}
		k := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !curve.IsOnCurve(k.X, k.Y) { //nolint:staticcheck // simple check of the point
			return nil, errors.New("invalid EC key")
		}
		return k, nil
	case "RSA":
		n, err1 := b64.DecodeString(j.N)
		e, err2 := b64.DecodeString(j.E)
		if err1 != nil || err2 != nil || len(n) < 256 {
			return nil, errors.New("invalid or too short RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	return nil, fmt.Errorf("the key type %q is not supported", j.Kty)
}

// thumbprint is the JWK thumbprint (RFC 7638) used in keyAuthorization.
func (j jwk) thumbprint() string {
	var s string
	switch j.Kty {
	case "EC":
		s = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, j.Crv, j.X, j.Y)
	case "RSA":
		s = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, j.E, j.N)
	}
	sum := sha256.Sum256([]byte(s))
	return b64.EncodeToString(sum[:])
}

func verifySignature(alg string, key crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "ES256", "ES384":
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("alg does not match the key")
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		if (alg == "ES256" && size != 32) || (alg == "ES384" && size != 48) || len(sig) != 2*size {
			return errors.New("invalid signature")
		}
		var digest []byte
		if alg == "ES256" {
			h := sha256.Sum256(signingInput)
			digest = h[:]
		} else {
			h := crypto.SHA384.New()
			h.Write(signingInput)
			digest = h.Sum(nil)
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return errors.New("invalid signature")
		}
		return nil
	case "RS256":
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("alg does not match the key")
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig)
	}
	return fmt.Errorf("the algorithm %q is not supported", alg)
}
