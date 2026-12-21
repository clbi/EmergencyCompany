// Package roll reads the machine's role, which the installer writes to
// /etc/emergencycompany/roll (internal/installer).
//
// A machine with the role dirigent-och-vard runs both the conductor and the
// host agent (ADR 0023). The conductor then pairs with the host agent on the
// same machine without the technician reading any code: the host agent
// writes the code to CodePath, which only root can read.
package role

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Path is the file with the machine's role.
const Path = "/etc/emergencycompany/roll"

// SammaMaskin is the role where the conductor and host run on the same machine.
const SammaMaskin = "dirigent-och-vard"

// CodePath is where the host agent on a machine with both roles leaves the
// pairing code for the conductor.
const CodePath = "/run/emergencycompany/parningskod"

// Read gives the role in the file path, or "" if the machine is not installed.
func Read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// IsSammaMaskin says whether the role file path says that the conductor and
// host run on the same machine.
func IsSammaMaskin(path string) bool { return Read(path) == SammaMaskin }

// WriteCode puts the pairing code in path, readable only by root.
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

// ReadCode reads the pairing code in path.
func ReadCode(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	c := strings.TrimSpace(string(b))
	if c == "" {
		return "", errors.New("the pairing code is empty")
	}
	return c, nil
}
