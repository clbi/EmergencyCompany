// Command ec-release creates and checks signed releases (ADR 0019).
// It is run by the workflow release.yml.
//
//	ec-release keygen                  new private key (base64) on stdout
//	ec-release pubkey                  public key for EC_RELEASE_KEY
//	ec-release manifest -version v… -raw image -out directory parts… -- files…
//	ec-release verify -key public directory
//	ec-release sbom -version v… -out file -part name=scan…   the bill of materials, see scripts/sbom.sh
//
// The private key is read from the environment variable EC_RELEASE_KEY.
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
	case "sbom":
		err = buildSBOM(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ec-release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ec-release keygen|pubkey|manifest|verify|sbom")
	os.Exit(2)
}

func privateKey() (ed25519.PrivateKey, error) {
	s := os.Getenv("EC_RELEASE_KEY")
	if s == "" {
		return nil, errors.New("EC_RELEASE_KEY is missing")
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
	version := fs.String("version", "", "the release's version, for example v2026.12.21")
	commit := fs.String("commit", "", "the commit the release is built from")
	raw := fs.String("raw", "", "the uncompressed image")
	changes := fs.String("changes", "", "JSON file with what is new, from scripts/changes.sh")
	out := fs.String("out", ".", "directory for manifest.json and manifest.json.sig")
	_ = fs.Parse(args)
	// The parts of the image come first, then "--" and other files.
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
	if *changes != "" {
		if m.Changes, err = release.ReadChanges(*changes); err != nil {
			return err
		}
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

// verify checks the signature and all files in the directory, as they are to
// be uploaded.
func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	keyStr := fs.String("key", release.PublicKey, "public key, base64")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("give the directory with the release")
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
			return fmt.Errorf("%s does not match the version file", f.Name)
		}
	}
	fmt.Printf("%s: the signature and %d files match\n", m.Version, len(m.Files))
	return nil
}
