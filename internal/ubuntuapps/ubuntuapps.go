// Package ubuntuapps is the list of programs to choose from for the Ubuntu
// computers (ADR 0050). Windows has its own in the package unattended.
package ubuntuapps

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// Where a program comes from, which its id starts with.
const (
	// Apt is a package in the computer's package archives, for example apt:vlc.
	Apt = "apt"
	// Snap is a program in the Snap Store, for example snap:spotify.
	Snap = "snap"
)

// catalogJSON is also read by image/e2e/ubuntu_apps.py, which checks that every
// program exists.
//
//go:embed ubuntu-apps.json
var catalogJSON []byte

// App is a program in the catalog.
type App struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

// Catalog is the programs to choose from, grouped by category.
var Catalog = sync.OnceValue(func() []App {
	var c struct {
		Apps []App `json:"apps"`
	}
	if err := json.Unmarshal(catalogJSON, &c); err != nil {
		panic("ubuntu-apps.json: " + err.Error())
	}
	return c.Apps
})

// A package name that ends with a minus sign would make apt remove the package.
// The same pattern is in company.schema.json.
var id = regexp.MustCompile(`^(apt:[a-z0-9][a-z0-9.+-]{0,98}[a-z0-9.+]|snap:[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?)$`)

// ValidID says whether s can be the id of a program.
func ValidID(s string) bool { return id.MatchString(s) }

// Split gives where the program with a valid id comes from and its name there.
func Split(s string) (source, name string) {
	source, name, _ = strings.Cut(s, ":")
	return source, name
}
