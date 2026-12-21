package export

import (
	"archive/zip"
	"bytes"
	"cmp"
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

// The files in the package.
const (
	fileManifest  = "manifest.json"
	fileUsers     = "anvandare.json"
	fileGroups    = "grupper.json"
	fileComputers = "datorer.json"
	fileDNS       = "dns.json"
	fileDHCP      = "dhcp.json"
	fileDomains   = "m365-domaner.json"
	fileLicenses  = "m365-licenser.json"
	// FileUsersCSV can be read in directly on the GUI's Users page.
	FileUsersCSV = "anvandare.csv"
	fileReport   = "rapport.txt"
	// FileCompany is the company description, if it is included.
	FileCompany = "company.yaml"
	// fileCompanyOld is the company description's name in packages from
	// before the format got English keys.
	fileCompanyOld = "foretaget.yaml"
)

// MaxSize is the largest package size that is read.
const MaxSize = 200 << 20

// Write writes the package as zip. With a passphrase it is encrypted (see Encrypt).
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
	if b.Company != "" {
		if err := add(FileCompany, []byte(b.Company)); err != nil {
			return err
		}
	}
	if err := writeDocuments(b.Documents, add, addJSON); err != nil {
		return err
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

// ErrPassphrase means that the package is encrypted and the passphrase is missing
// or wrong.
var ErrPassphrase = errors.New("the export package is encrypted: wrong or missing passphrase")

// Read reads a package that Write wrote.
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
	f, ok := files[FileCompany]
	if !ok {
		f, ok = files[fileCompanyOld]
	}
	if ok {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", FileCompany, err)
		}
		b.Company = string(data)
	}
	if b.Documents, err = readDocuments(files); err != nil {
		return nil, err
	}
	if b.Manifest.Format != Format {
		return nil, errors.New("the file is not an export package from ec-export")
	}
	if b.Manifest.Version > Version {
		return nil, fmt.Errorf("the export package has version %d, the conductor only understands up to version %d", b.Manifest.Version, Version)
	}
	return b, nil
}

// ImportableUsers are the users that should become people in the new directory:
// active, not built-in and with a first name and last name.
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

// ImportableGroups are the groups that are not built-in.
func ImportableGroups(b *Bundle) map[string]bool {
	out := map[string]bool{}
	for _, g := range b.Groups {
		if !g.System && g.Name != "" {
			out[g.Name] = true
		}
	}
	return out
}

// UsersCSV gives the users in the format the GUI's CSV import reads:
// first name;last name;username;email;phone;role;groups, with a UTF-8 BOM for Excel.
func UsersCSV(b *Bundle) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf")
	cw := csv.NewWriter(&buf)
	cw.Comma = ';'
	_ = cw.Write([]string{"first name", "last name", "username", "email", "phone", "role", "groups"})
	groups := ImportableGroups(b)
	for _, u := range ImportableUsers(b) {
		var gs []string
		for _, g := range u.Groups {
			if groups[g] {
				gs = append(gs, g)
			}
		}
		_ = cw.Write([]string{u.GivenName, u.Surname, u.UID, u.Mail, cmp.Or(u.Mobile, u.Phone), u.Title, strings.Join(gs, ",")})
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// Encrypted packages start with encMagic, followed by salt and nonce. The key is
// derived with scrypt and the content is encrypted with AES-256-GCM.
var encMagic = []byte("ECEXPORT1\n")

const (
	saltLen = 16
	scryptN = 1 << 15
)

// IsEncrypted says whether data is an encrypted package.
func IsEncrypted(data []byte) bool { return bytes.HasPrefix(data, encMagic) || isSealed(data) }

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

// Encrypt encrypts data with the passphrase.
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

// Decrypt decrypts a package that Encrypt or Seal wrote.
func Decrypt(data []byte, passphrase string) ([]byte, error) {
	if isSealed(data) {
		return unseal(data, passphrase)
	}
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
