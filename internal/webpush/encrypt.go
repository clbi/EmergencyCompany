package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	saltSize = 16
	authSize = 16
	// recordSize is also the largest body that every push service has to
	// accept (RFC 8030, section 7.2).
	recordSize = 4096
	// headerSize is the salt, the record size, the key's length and the key.
	headerSize = saltSize + 4 + 1 + 65
	// MaxPayload is the largest payload that fits, with the padding delimiter
	// and AES-GCM's tag (RFC 8291, section 4).
	MaxPayload = recordSize - headerSize - 1 - 16
	// paddingStep hides the payload's exact length from the push service. The
	// length could otherwise give away who a message is from.
	paddingStep = 256
)

func (k Keys) decode() (*ecdh.PublicKey, []byte, error) {
	b, err := decode64(k.P256dh)
	if err != nil {
		return nil, nil, errors.New("the browser's public key is not base64url")
	}
	pub, err := ecdh.P256().NewPublicKey(b)
	if err != nil {
		return nil, nil, errors.New("the browser's public key is not a point on P-256")
	}
	auth, err := decode64(k.Auth)
	if err != nil || len(auth) != authSize {
		return nil, nil, fmt.Errorf("the browser's authentication secret is not %d bytes in base64url", authSize)
	}
	return pub, auth, nil
}

// encrypt encrypts a payload with a new key and salt.
func encrypt(keys Keys, payload []byte) ([]byte, error) {
	pub, auth, err := keys.decode()
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("the message is %d bytes, at most %d fit", len(payload), MaxPayload)
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	padded := min((len(payload)/paddingStep+1)*paddingStep, MaxPayload)
	return seal(pub, auth, priv, salt, payload, padded-len(payload))
}

// seal makes the body of a push message: RFC 8291 with the content encoding
// aes128gcm (RFC 8188) and a single record.
func seal(browser *ecdh.PublicKey, auth []byte, priv *ecdh.PrivateKey, salt, payload []byte, padding int) ([]byte, error) {
	key, nonce, err := contentKey(browser, auth, priv, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	own := priv.PublicKey().Bytes()
	out := make([]byte, 0, headerSize+len(payload)+1+padding+gcm.Overhead())
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(own)))
	out = append(out, own...)

	// The delimiter 2 marks the last record. Zeros after it are padding.
	plain := make([]byte, len(payload)+1+padding)
	copy(plain, payload)
	plain[len(payload)] = 2
	return gcm.Seal(out, nonce, plain, nil), nil
}

// contentKey derives the key and the nonce (RFC 8291, section 3.4).
func contentKey(browser *ecdh.PublicKey, auth []byte, priv *ecdh.PrivateKey, salt []byte) (key, nonce []byte, err error) {
	shared, err := priv.ECDH(browser)
	if err != nil {
		return nil, nil, err
	}
	prk, err := hkdf.Extract(sha256.New, shared, auth)
	if err != nil {
		return nil, nil, err
	}
	info := "WebPush: info\x00" + string(browser.Bytes()) + string(priv.PublicKey().Bytes())
	ikm, err := hkdf.Expand(sha256.New, prk, info, 32)
	if err != nil {
		return nil, nil, err
	}
	if prk, err = hkdf.Extract(sha256.New, ikm, salt); err != nil {
		return nil, nil, err
	}
	if key, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16); err != nil {
		return nil, nil, err
	}
	nonce, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	return key, nonce, err
}
