// Package sbom puts together the release's bill of materials (ADR 0038): one
// CycloneDX file from Syft's scans of the USB image, the container images and
// the programs, plus the components that no scan can see.
//
// The components are listed flat, which every tool can read. Which part
// of the release a component is in is given by the dependencies: the release
// depends on its parts, and each part on what it contains.
package sbom

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// SpecVersion is the version of CycloneDX that is read and written.
const SpecVersion = "1.6"

// Component is a component in CycloneDX. Fields that are only passed on are raw.
type Component struct {
	Ref         string          `json:"bom-ref,omitempty"`
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Version     string          `json:"version,omitempty"`
	Description string          `json:"description,omitempty"`
	Hashes      json.RawMessage `json:"hashes,omitempty"`
	Licenses    json.RawMessage `json:"licenses,omitempty"`
	CPE         string          `json:"cpe,omitempty"`
	PURL        string          `json:"purl,omitempty"`
	Properties  []Property      `json:"properties,omitempty"`
}

// Property is a name and a value on a component.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Dependency says what a component depends on or contains.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Metadata describes the bill of materials itself.
type Metadata struct {
	Timestamp string     `json:"timestamp,omitempty"`
	Component *Component `json:"component,omitempty"`
}

// BOM is a CycloneDX document.
type BOM struct {
	Format       string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

// Part is a part of the release that Syft has scanned: the USB image or a
// container image, for example.
type Part struct {
	Component Component
	BOM       BOM
}

// Release is what the bill of materials is made from.
type Release struct {
	Version string
	Commit  string
	Built   time.Time
	Parts   []Part
	// Extra are components that are downloaded or copied into the release and
	// that no scan recognises.
	Extra []Component
	// Modules gives Go modules the version they were built from, where the
	// programs do not carry it or only carry a made-up one.
	Modules map[string]string
}

// locationProperty is where in the part a component was found.
const locationProperty = "emergencycompany:location"

// Container describes a container image by its reference (with a tag) and image ID.
func Container(ref, imageID string) (Component, error) {
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if slash < 0 || colon < slash || strings.Contains(ref, "@") {
		return Component{}, fmt.Errorf("the container image %q must have a registry and a tag", ref)
	}
	name, tag := ref[:colon], ref[colon+1:]
	registry, path, _ := strings.Cut(name, "/")
	purl := "pkg:docker/" + strings.TrimPrefix(path, "library/") + "@" + tag
	if registry != "docker.io" {
		purl += "?repository_url=" + registry
	}
	return Component{
		Type: "container", Name: name, Version: tag, PURL: purl,
		Properties: []Property{{Name: "emergencycompany:image-id", Value: imageID}},
	}, nil
}

// Build puts the parts together. It fails if a part is empty or if a version
// in Modules is not used, because then the scan has missed something.
func Build(r Release) (*BOM, error) {
	if r.Version == "" {
		return nil, errors.New("the release's version is missing")
	}
	if len(r.Parts) == 0 {
		return nil, errors.New("there are no parts")
	}
	root := Component{
		Ref: "emergencycompany", Type: "application", Name: "EmergencyCompany", Version: r.Version,
		PURL: "pkg:github/clbi/emergencycompany@" + r.Version,
	}
	if r.Commit != "" {
		root.Properties = []Property{{Name: "emergencycompany:commit", Value: r.Commit}}
	}
	out := &BOM{
		Format: "CycloneDX", SpecVersion: SpecVersion, SerialNumber: serialNumber(), Version: 1,
		Metadata: Metadata{Timestamp: r.Built.UTC().Format(time.RFC3339), Component: &root},
	}
	rootDep := Dependency{Ref: root.Ref}
	refs := map[string]bool{root.Ref: true}
	add := func(c Component) error {
		if refs[c.Ref] {
			return fmt.Errorf("%s exists twice", c.Ref)
		}
		refs[c.Ref] = true
		out.Components = append(out.Components, c)
		return nil
	}

	used := map[string]bool{}
	for _, p := range r.Parts {
		pc := p.Component
		pc.Ref = pc.Name
		components, deps, err := partComponents(pc.Ref, p.BOM, r.Modules, used)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pc.Name, err)
		}
		if err := add(pc); err != nil {
			return nil, err
		}
		rootDep.DependsOn = append(rootDep.DependsOn, pc.Ref)
		contains := Dependency{Ref: pc.Ref}
		for _, c := range components {
			if err := add(c); err != nil {
				return nil, err
			}
			contains.DependsOn = append(contains.DependsOn, c.Ref)
		}
		out.Dependencies = append(out.Dependencies, contains)
		out.Dependencies = append(out.Dependencies, deps...)
	}
	for _, c := range r.Extra {
		c.Ref = ref(root.Ref, c)
		if err := add(c); err != nil {
			return nil, err
		}
		rootDep.DependsOn = append(rootDep.DependsOn, c.Ref)
	}
	for m := range r.Modules {
		if !used[m] {
			return nil, fmt.Errorf("no program is built from the Go module %s", m)
		}
	}
	out.Dependencies = append([]Dependency{rootDep}, out.Dependencies...)
	return out, nil
}

// partComponents picks the packages out of a scan. The same package in several
// places in the part becomes one component with several locations.
func partComponents(part string, b BOM, modules map[string]string, used map[string]bool) ([]Component, []Dependency, error) {
	if b.Format != "CycloneDX" || b.SpecVersion != SpecVersion {
		return nil, nil, fmt.Errorf("expected CycloneDX %s, got %q %q", SpecVersion, b.Format, b.SpecVersion)
	}
	found := map[string]*Component{}
	newRef := map[string]string{} // Syft's reference to ours
	packages := false
	for _, c := range b.Components {
		// Syft lists the files that packages were found in, and Windows programs
		// without a version that it also lists as Go modules.
		if c.Type == "file" || (c.PURL == "" && c.Type != "operating-system") {
			continue
		}
		packages = packages || c.PURL != ""
		if v, ok := modules[c.Name]; ok && strings.HasPrefix(c.PURL, "pkg:golang/") {
			used[c.Name] = true
			c.Version, c.PURL, c.CPE = v, "pkg:golang/"+c.Name+"@"+v, ""
		}
		old := c.Ref
		locations := locations(c.Properties)
		c.Ref, c.Properties = ref(part, c), nil
		newRef[old] = c.Ref
		if found[c.Ref] == nil {
			found[c.Ref] = &c
		}
		f := found[c.Ref]
		for _, l := range locations {
			if !slices.Contains(f.Properties, l) {
				f.Properties = append(f.Properties, l)
			}
		}
	}
	if !packages {
		return nil, nil, errors.New("the scan found no packages")
	}
	var components []Component
	for _, k := range slices.Sorted(maps.Keys(found)) {
		components = append(components, *found[k])
	}

	dependsOn := map[string][]string{}
	for _, d := range b.Dependencies {
		from := newRef[d.Ref]
		if from == "" {
			continue
		}
		for _, t := range d.DependsOn {
			if to := newRef[t]; to != "" && to != from {
				dependsOn[from] = append(dependsOn[from], to)
			}
		}
	}
	var deps []Dependency
	for _, k := range slices.Sorted(maps.Keys(dependsOn)) {
		slices.Sort(dependsOn[k])
		deps = append(deps, Dependency{Ref: k, DependsOn: slices.Compact(dependsOn[k])})
	}
	return components, deps, nil
}

// ref gives a component a reference that is unique within the release.
func ref(part string, c Component) string {
	if c.PURL != "" {
		return part + "#" + c.PURL
	}
	return part + "#" + c.Type + ":" + c.Name + "@" + c.Version
}

func locations(ps []Property) []Property {
	var out []Property
	for _, p := range ps {
		if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
			out = append(out, Property{Name: locationProperty, Value: p.Value})
		}
	}
	return out
}

// serialNumber is a random UUID (version 4), which CycloneDX wants.
func serialNumber() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
