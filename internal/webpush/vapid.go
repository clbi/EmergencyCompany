package webpush

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Key is the server's VAPID key. Browsers tie their subscriptions to it, so if
// it is lost every user has to turn on notifications again.
type Key struct {
	private *ecdsa.PrivateKey
	public  string
}

// NewKey creates a key.
func NewKey() (*Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newKey(k)
}

func newKey(k *ecdsa.PrivateKey) (*Key, error) {
	pub, err := k.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	return &Key{private: k, public: base64.RawURLEncoding.EncodeToString(pub.Bytes())}, nil
}

// ParseKey reads a key that MarshalPEM has written.
func ParseKey(b []byte) (*Key, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("the VAPID key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the VAPID key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("the VAPID key is not a P-256 key")
	}
	return newKey(ek)
}

// MarshalPEM gives the private key as PKCS #8.
func (k *Key) MarshalPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadKey reads the key from a file, and creates it the first time. A file
// that cannot be read is an error and is never replaced, since a new key would
// make every subscription useless.
func LoadKey(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return ParseKey(b)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, err := NewKey()
	if err != nil {
		return nil, err
	}
	if b, err = k.MarshalPEM(); err != nil {
		return nil, err
	}
	// CreateTemp makes a file that only the owner can read. It is complete
	// before it gets its name, so a power cut does not leave half a key.
	f, err := os.CreateTemp(filepath.Dir(path), ".vapid-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	return k, os.Rename(f.Name(), path)
}

// Public is what the page gives as applicationServerKey when it subscribes.
func (k *Key) Public() string { return k.public }

const (
	// tokenLife is under the 24 hours that RFC 8292 allows, with room for a
	// clock that is wrong.
	tokenLife = 12 * time.Hour
	// tokenReuse is how long a token is used. Apple asks for at least an hour.
	tokenReuse = 6 * time.Hour
)

// vapid makes the Authorization header, with one token per push service.
type vapid struct {
	key     *Key
	contact string
	now     func() time.Time

	mu     sync.Mutex
	tokens map[string]token
}

type token struct {
	header string
	made   time.Time
}

// authorization gives the header for a push service's origin.
func (v *vapid) authorization(origin string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	// The age is negative if the clock has been set back, and then the token
	// may be valid for too long.
	if t, ok := v.tokens[origin]; ok {
		if age := now.Sub(t.made); age >= 0 && age < tokenReuse {
			return t.header, nil
		}
	}
	jwt, err := v.key.sign(origin, v.contact, now.Add(tokenLife))
	if err != nil {
		return "", err
	}
	t := token{header: "vapid t=" + jwt + ", k=" + v.key.public, made: now}
	// The origins come from users, and there are many possible names under
	// some push services.
	if v.tokens == nil || len(v.tokens) >= 100 {
		v.tokens = map[string]token{}
	}
	v.tokens[origin] = t
	return t.header, nil
}

// sign makes the token of RFC 8292, section 2, a JWT signed with ES256.
func (k *Key) sign(aud, sub string, exp time.Time) (string, error) {
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{aud, exp.Unix(), sub})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	in := enc.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + enc.EncodeToString(sig), nil
}
