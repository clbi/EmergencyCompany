//go:build !windows && !linux && !darwin

package clientagent

// NewSystem gives a simulated computer on systems the agent does not support.
func NewSystem(dir string) System { return &Simulated{Dir: dir} }

// DefaultDir is the agent's directory.
func DefaultDir() string { return "/var/lib/ec-klient" }
