//go:build !windows && !linux && !darwin

package klientagent

// NewSystem ger en simulerad dator på system som agenten inte stöder.
func NewSystem(dir string) System { return &Simulated{Dir: dir} }

// DefaultDir är agentens katalog.
func DefaultDir() string { return "/var/lib/ec-klient" }
