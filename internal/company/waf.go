package company

import (
	"fmt"
	"slices"
	"strings"
)

// WAF is the web application firewall in front of the company's web services
// and own apps (ADR 0035). Without it in the file, everything is protected.
type WAF struct {
	// Mode is what happens to a request that looks like an attack; empty means
	// WAFBlock. With WAFOff the firewall is removed and the names in the DNS go
	// straight to the services.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// Apps are the services in WAFServices and the own apps that need another
	// mode than the rest. WAFOff here still goes through the firewall, but
	// nothing is inspected.
	Apps map[string]string `yaml:"apps,omitempty" json:"apps,omitempty"`
}

// The modes.
const (
	WAFBlock  = "block"
	WAFDetect = "detect"
	WAFOff    = "off"
)

// WAFModes are the modes, from the strictest.
var WAFModes = []string{WAFBlock, WAFDetect, WAFOff}

// WAFServices are the names in the company's domain of the built-in services
// behind the firewall. socd is not among them since it controls the firewall
// and has to work when the firewall does not. Neither is anything that talks to
// machines with client certificates or other protocols than HTTPS.
var WAFServices = []string{"id", "chatt", "valv", "git", "cccp", "intranet"}

// wafDefaults are services with a default of their own. CCCP takes in every
// machine's whole audit report, with commands and settings that look like attacks.
var wafDefaults = map[string]string{"cccp": WAFDetect}

// On says whether the firewall is in use.
func (w WAF) On() bool { return w.Mode != WAFOff }

// ModeOf is the mode for a service or an own app.
func (w WAF) ModeOf(name string) string {
	if m := w.Apps[name]; m != "" {
		return m
	}
	mode := orDefault(w.Mode, WAFBlock)
	if d := wafDefaults[name]; d != "" && mode == WAFBlock {
		return d
	}
	return mode
}

// BehindWAF is true when the app's web address goes to the firewall. The name
// of an app that also publishes other ports has to go to its host.
func (a App) BehindWAF() bool { return a.Port != 0 && len(a.Ports) == 0 }

func (f *Description) checkWAF() []string {
	var errs []string
	if f.WAF.Mode != "" && !slices.Contains(WAFModes, f.WAF.Mode) {
		errs = append(errs, "waf.mode: must be one of "+strings.Join(WAFModes, ", "))
	}
	for _, n := range sortedKeys(f.WAF.Apps) {
		if !slices.Contains(WAFModes, f.WAF.Apps[n]) {
			errs = append(errs, fmt.Sprintf("waf.apps.%s: must be one of %s", n, strings.Join(WAFModes, ", ")))
		}
		if !slices.Contains(WAFServices, n) && !slices.ContainsFunc(f.Apps, func(a App) bool { return a.Name == n }) {
			errs = append(errs, fmt.Sprintf("waf.apps.%s: there is no such app; the services are %s", n, strings.Join(WAFServices, ", ")))
		}
	}
	return errs
}

func diffWAF(a, b WAF) []Change {
	var out []Change
	if x, y := orDefault(a.Mode, WAFBlock), orDefault(b.Mode, WAFBlock); x != y {
		out = append(out, Change{Path: "waf.mode", Description: "Set the web application firewall to " + y})
	}
	for _, n := range sortedKeys(b.Apps) {
		if a.Apps[n] != b.Apps[n] {
			out = append(out, Change{Path: "waf.apps." + n, Description: "Set the web application firewall to " + b.Apps[n] + " for " + n})
		}
	}
	for _, n := range sortedKeys(a.Apps) {
		if b.Apps[n] == "" {
			out = append(out, Change{Path: "waf.apps." + n, Description: "Use the default in the web application firewall for " + n})
		}
	}
	return out
}
