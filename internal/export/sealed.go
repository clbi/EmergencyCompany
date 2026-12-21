package export

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/scrypt"
)

// Sealed packages are for the collector, which runs unattended (ADR 0029).
// The passphrase gives an X25519 key pair, and the collector's computer only
// has the public half: it can make packages but not open them. To open one,
// the passphrase is entered as usual.
//
// A sealed package is sealMagic, the salt for scrypt, a one-time public key
// and the content, encrypted with AES-256-GCM with a key used only once.
var sealMagic = []byte("ECEXPORT2\n")

const (
	pubLen     = 32
	sealHeader = 10 + saltLen + pubLen
)

// SealKey is the public half of a passphrase. It is not secret.
type SealKey struct {
	Salt   []byte `json:"salt"`
	Public []byte `json:"public"`
}

// NewSealKey makes the key for a passphrase.
func NewSealKey(passphrase string) (SealKey, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return SealKey{}, err
	}
	k, err := sealPrivate(passphrase, salt)
	if err != nil {
		return SealKey{}, err
	}
	return SealKey{Salt: salt, Public: k.PublicKey().Bytes()}, nil
}

func sealPrivate(passphrase string, salt []byte) (*ecdh.PrivateKey, error) {
	b, err := scrypt.Key([]byte(passphrase), salt, scryptN, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(b)
}

func sealGCM(shared, oneTime, public []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, shared, append(bytes.Clone(oneTime), public...), string(sealMagic), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts data for the key.
func (k SealKey) Seal(data []byte) ([]byte, error) {
	if len(k.Salt) != saltLen {
		return nil, errors.New("invalid key for the packages")
	}
	to, err := ecdh.X25519().NewPublicKey(k.Public)
	if err != nil {
		return nil, err
	}
	once, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := once.ECDH(to)
	if err != nil {
		return nil, err
	}
	oneTime := once.PublicKey().Bytes()
	gcm, err := sealGCM(shared, oneTime, k.Public)
	if err != nil {
		return nil, err
	}
	header := append(append(bytes.Clone(sealMagic), k.Salt...), oneTime...)
	// The key is used for this package only, so a fixed nonce is fine.
	return gcm.Seal(bytes.Clone(header), make([]byte, gcm.NonceSize()), data, header), nil
}

func isSealed(data []byte) bool { return bytes.HasPrefix(data, sealMagic) }

func unseal(data []byte, passphrase string) ([]byte, error) {
	if len(data) < sealHeader {
		return nil, errors.New("the export package is cut off")
	}
	header, rest := data[:sealHeader], data[sealHeader:]
	k, err := sealPrivate(passphrase, header[len(sealMagic):len(sealMagic)+saltLen])
	if err != nil {
		return nil, err
	}
	oneTime := header[len(sealMagic)+saltLen:]
	from, err := ecdh.X25519().NewPublicKey(oneTime)
	if err != nil {
		return nil, err
	}
	shared, err := k.ECDH(from)
	if err != nil {
		return nil, err
	}
	gcm, err := sealGCM(shared, oneTime, k.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), rest, header)
	if err != nil {
		return nil, ErrPassphrase
	}
	return out, nil
}

// WriteSealed gives the package encrypted for the key.
func WriteSealed(b *Bundle, k SealKey) ([]byte, error) {
	var buf bytes.Buffer
	if err := Write(&buf, b, ""); err != nil {
		return nil, err
	}
	return k.Seal(buf.Bytes())
}
