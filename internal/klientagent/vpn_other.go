//go:build !windows && !linux && !darwin

package klientagent

// NewTunnel gives no tunnel on systems the agent does not support.
func NewTunnel(System) Tunnel { return nil }
