// Command ec-release skapar och kontrollerar signerade releaser (ADR 0019).
// Det körs av arbetsflödet release.yml.
//
//	ec-release keygen                  ny privat nyckel (base64) på stdout
//	ec-release pubkey                  publik nyckel för EC_RELEASE_KEY
//	ec-release manifest -version v… -raw imagen -out katalog delar… -- filer…
//	ec-release verify -key publik katalog
//
// Den privata nyckeln läses från miljövariabeln EC_RELEASE_KEY.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/clbi/emergencycompany/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen()
	case "pubkey":
		err = pubkey()
	case "manifest":
		err = manifest(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ec-release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "användning: ec-release keygen|pubkey|manifest|verify")
	os.Exit(2)
}

func privateKey() (ed25519.PrivateKey, error) {
	s := os.Getenv("EC_RELEASE_KEY")
	if s == "" {
		return nil, errors.New("EC_RELEASE_KEY saknas")
	}
	return release.ParsePrivateKey(s)
}

func keygen() error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(priv.Seed()))
	return nil
}

func pubkey() error {
	k, err := privateKey()
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)))
	return nil
}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	version := fs.String("version", "", "releasens version, till exempel v2026.12.21")
	commit := fs.String("commit", "", "commit som releasen byggs från")
	raw := fs.String("raw", "", "den okomprimerade imagen")
	out := fs.String("out", ".", "katalog för manifest.json och manifest.json.sig")
	_ = fs.Parse(args)
	// Delarna av imagen kommer först, sedan "--" och övriga filer.
	var parts, files []string
	rest := fs.Args()
	for i, a := range rest {
		if a == "--" {
			parts, files = rest[:i], rest[i+1:]
			break
		}
	}
	if parts == nil && files == nil {
		parts = rest
	}
	k, err := privateKey()
	if err != nil {
		return err
	}
	m, err := release.BuildManifest(*version, *commit, time.Now(), *raw, parts, files)
	if err != nil {
		return err
	}
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, release.ManifestName), b, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*out, release.SignatureName), release.Sign(k, b), 0o644)
}

// verify kontrollerar signaturen och alla filer i katalogen, som de ska
// laddas upp.
func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	keyStr := fs.String("key", release.PublicKey, "publik nyckel, base64")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("ange katalogen med releasen")
	}
	dir := fs.Arg(0)
	key, err := release.ParseKey(*keyStr)
	if err != nil {
		return err
	}
	man, err := os.ReadFile(filepath.Join(dir, release.ManifestName))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.SignatureName))
	if err != nil {
		return err
	}
	m, err := release.Verify(key, man, sig)
	if err != nil {
		return err
	}
	for _, f := range m.Files {
		got, err := release.HashFile(filepath.Join(dir, f.Name))
		if err != nil {
			return err
		}
		if got != f {
			return fmt.Errorf("%s stämmer inte med versionsfilen", f.Name)
		}
	}
	fmt.Printf("%s: signaturen och %d filer stämmer\n", m.Version, len(m.Files))
	return nil
}
