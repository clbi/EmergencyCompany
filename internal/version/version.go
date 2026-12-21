// Package version holds the build's version, set via -ldflags at build time.
package version

// Version is set at build time with -ldflags "-X github.com/clbi/emergencycompany/internal/version.Version=...".
var Version = "dev"
