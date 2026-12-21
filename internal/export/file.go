package export

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// Filerna i paketet.
const (
	fileManifest  = "manifest.json"
	fileUsers     = "anvandare.json"
	fileGroups    = "grupper.json"
	fileComputers = "datorer.json"
	fileDNS       = "dns.json"
	fileDHCP      = "dhcp.json"
	fileDomains   = "m365-domaner.json"
	fileLicenses  = "m365-licenser.json"
	// FileUsersCSV kan läsas in direkt på GUI:ts sida Användare.
	FileUsersCSV = "anvandare.csv"
	fileReport   = "rapport.txt"
	// FileForetaget är företagsbeskrivningen, om den följer med.
	FileForetaget = "foretaget.yaml"
)

// MaxSize är den största paketstorlek som läses.
const MaxSize = 200 << 20

// Write skriver paketet som zip. Med en lösenfras krypteras det (se Encrypt).
func Write(w io.Writer, b *Bundle, passphrase string) error {
	b.Normalize()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: b.Manifest.Created})
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}
	addJSON := func(name string, v any) error {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return add(name, append(data, '\n'))
	}
	for _, f := range []struct {
		name string
		v    any
	}{
		{fileManifest, b.Manifest}, {fileUsers, nonNil(b.Users)}, {fileGroups, nonNil(b.Groups)},
		{fileComputers, nonNil(b.Computers)}, {fileDNS, nonNil(b.DNS)}, {fileDHCP, nonNil(b.DHCP)},
		{fileDomains, nonNil(b.Domains)}, {fileLicenses, nonNil(b.Licenses)},
	} {
		if err := addJSON(f.name, f.v); err != nil {
			return err
		}
	}
	csvData, err := UsersCSV(b)
	if err != nil {
		return err
	}
	if err := add(FileUsersCSV, csvData); err != nil {
		return err
	}
	if err := add(fileReport, []byte(Report(b))); err != nil {
		return err
	}
	if b.Foretaget != "" {
		if err := add(FileForetaget, []byte(b.Foretaget)); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	data := buf.Bytes()
	if passphrase != "" {
		if data, err = Encrypt(data, passphrase); err != nil {
			return err
		}
	}
	_, err = w.Write(data)
	return err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ErrPassphrase betyder att paketet är krypterat och lösenfrasen saknas
// eller är fel.
var ErrPassphrase = errors.New("the export package is encrypted: wrong or missing passphrase")

// Read läser ett paket som Write skrivit.
func Read(data []byte, passphrase string) (*Bundle, error) {
	if IsEncrypted(data) {
		if passphrase == "" {
			return nil, ErrPassphrase
		}
		var err error
		if data, err = Decrypt(data, passphrase); err != nil {
			return nil, err
		}
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("the file is not an export package (neither zip nor encrypted package)")
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	read := func(name string, v any) error {
		f, ok := files[name]
		if !ok {
			return nil
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		if err := json.NewDecoder(io.LimitReader(rc, MaxSize)).Decode(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	b := &Bundle{}
	if _, ok := files[fileManifest]; !ok {
		return nil, errors.New("the file is not an export package: manifest.json is missing")
	}
	for _, f := range []struct {
		name string
		v    any
	}{
		{fileManifest, &b.Manifest}, {fileUsers, &b.Users}, {fileGroups, &b.Groups},
		{fileComputers, &b.Computers}, {fileDNS, &b.DNS}, {fileDHCP, &b.DHCP},
		{fileDomains, &b.Domains}, {fileLicenses, &b.Licenses},
	} {
		if err := read(f.name, f.v); err != nil {
			return nil, err
		}
	}
	if f, ok := files[FileForetaget]; ok {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", FileForetaget, err)
		}
		b.Foretaget = string(data)
	}
	if b.Manifest.Format != Format {
		return nil, errors.New("the file is not an export package from ec-export")
	}
	if b.Manifest.Version > Version {
		return nil, fmt.Errorf("the export package has version %d, the conductor only understands up to version %d", b.Manifest.Version, Version)
	}
	return b, nil
}

// ImportableUsers är de användare som ska bli personer i den nya katalogen:
// aktiva, inte inbyggda och med förnamn och efternamn.
func ImportableUsers(b *Bundle) []User {
	var out []User
	for _, u := range b.Users {
		if u.System || u.Disabled || u.UID == "" || u.GivenName == "" || u.Surname == "" {
			continue
		}
		out = append(out, u)
	}
	return out
}

// ImportableGroups är grupperna som inte är inbyggda.
func ImportableGroups(b *Bundle) map[string]bool {
	out := map[string]bool{}
	for _, g := range b.Groups {
		if !g.System && g.Name != "" {
			out[g.Name] = true
		}
	}
	return out
}

// UsersCSV ger användarna i formatet som GUI:ts CSV-import läser:
// förnamn;efternamn;användarnamn;e-post;grupper, med UTF-8-BOM för Excel.
func UsersCSV(b *Bundle) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf")
	cw := csv.NewWriter(&buf)
	cw.Comma = ';'
	_ = cw.Write([]string{"förnamn", "efternamn", "användarnamn", "e-post", "grupper"})
	groups := ImportableGroups(b)
	for _, u := range ImportableUsers(b) {
		var gs []string
		for _, g := range u.Groups {
			if groups[g] {
				gs = append(gs, g)
			}
		}
		_ = cw.Write([]string{u.GivenName, u.Surname, u.UID, u.Mail, strings.Join(gs, ",")})
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// Krypterade paket börjar med encMagic, följt av salt och nonce. Nyckeln tas
// fram med scrypt och innehållet krypteras med AES-256-GCM.
var encMagic = []byte("ECEXPORT1\n")

const (
	saltLen = 16
	scryptN = 1 << 15
)

// IsEncrypted säger om data är ett krypterat paket.
func IsEncrypted(data []byte) bool { return bytes.HasPrefix(data, encMagic) }

func gcmFor(passphrase string, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(passphrase), salt, scryptN, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt krypterar data med lösenfrasen.
func Encrypt(data []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := gcmFor(passphrase, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append(append([]byte{}, encMagic...), salt...), nonce...)
	return gcm.Seal(out, nonce, data, encMagic), nil
}

// Decrypt dekrypterar ett paket som Encrypt skrivit.
func Decrypt(data []byte, passphrase string) ([]byte, error) {
	if !IsEncrypted(data) || len(data) < len(encMagic)+saltLen+12 {
		return nil, errors.New("not an encrypted export package")
	}
	rest := data[len(encMagic):]
	gcm, err := gcmFor(passphrase, rest[:saltLen])
	if err != nil {
		return nil, err
	}
	rest = rest[saltLen:]
	n := gcm.NonceSize()
	out, err := gcm.Open(nil, rest[:n], rest[n:], encMagic)
	if err != nil {
		return nil, ErrPassphrase
	}
	return out, nil
}
