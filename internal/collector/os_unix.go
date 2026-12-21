//go:build !windows

package collector

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// IsAdmin says whether the program may set up the schedule.
func IsAdmin() bool { return os.Geteuid() == 0 }

func program() string { return "/usr/local/bin/ec-export" }

// protect gives only root access.
func protect(dir string) error { return os.Chmod(dir, 0o700) }

func command(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
