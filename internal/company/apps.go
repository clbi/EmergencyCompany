package company

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// App is a container of the company's own, from any registry (ADR 0026).
type App struct {
	Name  string `yaml:"name" json:"name"`
	Image string `yaml:"image" json:"image"`
	// Port is where the app answers http in the container. The app is then
	// reached at https://<name>.<domain>.
	Port int `yaml:"port,omitempty" json:"port,omitempty"`
	// Ports are published on the host's address in the company network.
	Ports []AppPort `yaml:"ports,omitempty" json:"ports,omitempty"`
	// Data is the directory in the container that is kept and backed up.
	Data string `yaml:"data,omitempty" json:"data,omitempty"`
	// Owner is the user the container runs as, which gets to own Data.
	Owner int               `yaml:"owner,omitempty" json:"owner,omitempty"`
	Env   map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	// Secrets are environment variables and the names of the secrets they get
	// their values from.
	Secrets map[string]string `yaml:"secrets,omitempty" json:"secrets,omitempty"`
	Args    []string          `yaml:"args,omitempty" json:"args,omitempty"`
	// Host is where the app runs; empty means the router.
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
}

// AppPort is a port of an app on its host's address.
type AppPort struct {
	Proto     string `yaml:"proto,omitempty" json:"proto,omitempty"`
	Port      int    `yaml:"port" json:"port"`
	Container int    `yaml:"container,omitempty" json:"container,omitempty"`
}

// Protocol is tcp unless the port says udp.
func (p AppPort) Protocol() string { return orDefault(p.Proto, "tcp") }

// Registry is the host name of the image's registry.
func (a App) Registry() string {
	r, _, _ := strings.Cut(a.Image, "/")
	return r
}

// HasName is true when the app gets a name in the company's DNS.
func (a App) HasName() bool { return a.Port != 0 || len(a.Ports) > 0 }

// ReservedNames are names in the company's zone that an app cannot have,
// because the plan uses them.
var ReservedNames = []string{"id", "chatt", "valv", "vpn", "pki", "soc", "deploy", "ad", "klient", "filer", "backup", "cccp", "git",
	"radius", "gw", "dns", "ntp", "ldap", "localhost", "intranet", "intake"}

// reservedPorts are used on the hosts' own addresses: the app proxy, the
// directory's API, the host agent, pairing, the receiver for collected
// packages and the conductor's GUI.
var reservedPorts = map[string]bool{"tcp/443": true, "tcp/7389": true, "tcp/7443": true, "udp/7445": true, "tcp/7446": true, "tcp/7447": true, "tcp/8080": true,
	"tcp/53": true, "udp/53": true, "udp/67": true, "udp/68": true, "udp/123": true}

// reservedDirs cannot be replaced by the app's data without breaking the
// container.
var reservedDirs = []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr"}

var (
	envRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// SecretNameRE is what a secret for an app may be called.
	SecretNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// checkApps checks what the schema cannot express about the apps.
func (f *Description) checkApps() []string {
	var errs []string
	names := map[string]bool{}
	ports := map[string]string{}
	for _, a := range f.Apps {
		fail := func(format string, args ...any) {
			errs = append(errs, "apps."+a.Name+": "+fmt.Sprintf(format, args...))
		}
		if names[a.Name] {
			fail("appears twice")
		}
		names[a.Name] = true
		if slices.Contains(ReservedNames, a.Name) {
			fail("the name is used by the environment; choose another one")
		}
		if a.HasName() {
			for _, h := range f.Hosts {
				if strings.EqualFold(h.Name, a.Name) {
					fail("a host has the same name")
				}
			}
			for _, p := range f.DNS.Records {
				if strings.EqualFold(p.Name, a.Name) || f.Company.Domain != "" && strings.EqualFold(p.Name, a.Name+"."+f.Company.Domain+".") {
					fail("there is already a DNS record with the same name")
				}
			}
		}
		if a.Data != "" {
			if path.Clean(a.Data) != a.Data || a.Data == "/" {
				fail("data must be a directory without .. or a trailing slash, for example /var/lib/%s", a.Name)
			} else if slices.Contains(reservedDirs, a.Data) || a.Data == "/etc/ec" {
				fail("data cannot replace %s in the container", a.Data)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(a.Env)) {
			if !envRE.MatchString(k) {
				fail("env: %q is not a valid variable name", k)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(a.Secrets)) {
			if !envRE.MatchString(k) {
				fail("secrets: %q is not a valid variable name", k)
			}
			if !SecretNameRE.MatchString(a.Secrets[k]) {
				fail("secrets: %s: give the name of a secret with a–z, 0–9, dots and hyphens", k)
			}
			if _, ok := a.Env[k]; ok {
				fail("%s is both in env and in secrets", k)
			}
		}
		for _, p := range a.Ports {
			key := fmt.Sprintf("%s/%d", p.Protocol(), p.Port)
			if reservedPorts[key] {
				fail("the port %s is used by the host", key)
			}
			if other := ports[a.Host+" "+key]; other != "" {
				fail("the port %s is already used by %s", key, other)
			}
			ports[a.Host+" "+key] = a.Name
		}
	}
	return errs
}

// diffApps describes a new image more clearly than "Change the app".
func diffApps(a, b []App) []Change {
	out := diffList("apps", "the app", a, b, func(x App) string { return x.Name })
	image := func(list []App, name string) string {
		for _, x := range list {
			if "apps."+x.Name == name {
				return x.Image
			}
		}
		return ""
	}
	for i, c := range out {
		x, y := image(a, c.Path), image(b, c.Path)
		switch {
		case x == "":
			out[i].Description += " (" + y + ")"
		case y != "" && x != y:
			out[i].Description += " from " + x + " to " + y
		}
	}
	return out
}
