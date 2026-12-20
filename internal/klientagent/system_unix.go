//go:build linux || darwin

package klientagent

import "runtime"

// NewSystem ger systemet agenten körs på.
func NewSystem(string) System { return &Unix{OS: runtime.GOOS} }

// DefaultDir är agentens katalog.
func DefaultDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/ec-klient"
	}
	return "/var/lib/ec-klient"
}
