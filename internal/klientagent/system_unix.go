//go:build linux || darwin

package klientagent

import "runtime"

// NewSystem gives the system the agent runs on.
func NewSystem(string) System { return &Unix{OS: runtime.GOOS} }

// DefaultDir is the agent's directory.
func DefaultDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/ec-klient"
	}
	return "/var/lib/ec-klient"
}
