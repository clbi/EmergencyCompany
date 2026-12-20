// Package version håller byggets version, satt via -ldflags vid bygge.
package version

// Version sätts vid bygge med -ldflags "-X github.com/clbi/emergencycompany/internal/version.Version=...".
var Version = "dev"
