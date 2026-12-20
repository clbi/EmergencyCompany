//go:build !windows && !linux && !darwin

package klientagent

// NewTunnel ger ingen tunnel på system som agenten inte stöder.
func NewTunnel(System) Tunnel { return nil }
