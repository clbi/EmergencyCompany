package idp

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"

	"golang.org/x/crypto/chacha20poly1305"
)

// sealer encrypts what the service has to remember about a started sign-in, so
// that the browser keeps it instead of the service. Anyone can start a sign-in,
// so keeping them in memory would let anyone fill it. The key is new at each
// start: a sign-in under way then has to be started again.
type sealer struct{ aead cipher.AEAD }

func newSealer() sealer {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	return sealer{a}
}

// seal encrypts v. What is sealed as one kind cannot be opened as another.
func (s sealer) seal(kind string, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only our own types are sealed
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, b, []byte(kind)))
}

func (s sealer) open(kind, token string, v any) bool {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) < s.aead.NonceSize() {
		return false
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, b[:n], b[n:], []byte(kind))
	return err == nil && json.Unmarshal(plain, v) == nil
}
