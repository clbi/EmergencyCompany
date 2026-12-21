// Package roll läser maskinens roll, som installationsprogrammet skriver i
// /etc/emergencycompany/roll (internal/installer).
//
// En maskin med rollen dirigent-och-vard kör både dirigenten och
// värdagenten (ADR 0023). Dirigenten parar då ihop sig med värdagenten på
// samma maskin utan att teknikern behöver läsa av någon kod: värdagenten
// skriver koden i CodePath, som bara root kan läsa.
package roll

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Path är filen med maskinens roll.
const Path = "/etc/emergencycompany/roll"

// SammaMaskin är rollen där dirigent och värd kör på samma maskin.
const SammaMaskin = "dirigent-och-vard"

// CodePath är där värdagenten på en maskin med båda rollerna lägger
// parningskoden åt dirigenten.
const CodePath = "/run/emergencycompany/parningskod"

// Read ger rollen i filen path, eller "" om maskinen inte är installerad.
func Read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// IsSammaMaskin säger om rollfilen path anger att dirigent och värd kör på
// samma maskin.
func IsSammaMaskin(path string) bool { return Read(path) == SammaMaskin }

// WriteCode lägger parningskoden i path, läsbar bara för root.
func WriteCode(path, code string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".ny"
	if err := os.WriteFile(tmp, []byte(code+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadCode läser parningskoden i path.
func ReadCode(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	c := strings.TrimSpace(string(b))
	if c == "" {
		return "", errors.New("parningskoden är tom")
	}
	return c, nil
}
