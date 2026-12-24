package sbom

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func at(path string) []Property {
	return []Property{{Name: "syft:package:type", Value: "x"}, {Name: "syft:location:0:path", Value: path}}
}

func scan(cs ...Component) BOM {
	return BOM{Format: "CycloneDX", SpecVersion: SpecVersion, Components: cs}
}

func testRelease(t *testing.T) Release {
	t.Helper()
	image := scan(
		Component{Ref: "f", Type: "file", Name: "/dirigent"},
		Component{Ref: "os", Type: "operating-system", Name: "ubuntu", Version: "24.04"},
		Component{Ref: "exe", Type: "application", Name: "ec-klient", Version: "UNKNOWN"},
		Component{Ref: "bash", Type: "library", Name: "bash", Version: "5.2", PURL: "pkg:deb/ubuntu/bash@5.2"},
		Component{Ref: "libc", Type: "library", Name: "libc6", Version: "2.39", PURL: "pkg:deb/ubuntu/libc6@2.39"},
		Component{Ref: "m1", Type: "library", Name: "example.com/own", Version: "UNKNOWN", CPE: "cpe", PURL: "pkg:golang/example.com/own", Properties: at("/dirigent")},
		Component{Ref: "m2", Type: "library", Name: "example.com/own", Version: "v0.0.0-1", PURL: "pkg:golang/example.com/own@v0.0.0-1", Properties: at("/vardagent")},
	)
	image.Dependencies = []Dependency{{Ref: "bash", DependsOn: []string{"libc", "f"}}, {Ref: "f", DependsOn: []string{"bash"}}}
	c, err := Container("docker.io/library/postgres:16-alpine", "sha256:abc")
	if err != nil {
		t.Fatal(err)
	}
	return Release{
		Version: "v2026.12.24", Commit: "c0ffee", Built: time.Unix(0, 0),
		Parts: []Part{
			{Component: Component{Type: "application", Name: "usb-image"}, BOM: image},
			{Component: c, BOM: scan(Component{Ref: "bash", Type: "library", Name: "bash", Version: "5.2", PURL: "pkg:deb/ubuntu/bash@5.2"})},
		},
		Extra:   []Component{{Type: "application", Name: "wimboot", Version: "v2.8.0", PURL: "pkg:github/ipxe/wimboot@v2.8.0"}},
		Modules: map[string]string{"example.com/own": "v2026.12.24"},
	}
}

func TestBuild(t *testing.T) {
	b, err := Build(testRelease(t))
	if err != nil {
		t.Fatal(err)
	}
	byRef := map[string]Component{}
	for _, c := range b.Components {
		byRef[c.Ref] = c
	}
	if len(byRef) != 8 || len(b.Components) != 8 {
		t.Errorf("expected 8 components with their own references, got %+v", b.Components)
	}
	own := byRef["usb-image#pkg:golang/example.com/own@v2026.12.24"]
	want := []Property{{locationProperty, "/dirigent"}, {locationProperty, "/vardagent"}}
	if own.Version != "v2026.12.24" || own.CPE != "" || !slices.Equal(own.Properties, want) {
		t.Errorf("our own module: %+v", own)
	}
	deps := map[string][]string{}
	for _, d := range b.Dependencies {
		deps[d.Ref] = d.DependsOn
		for _, r := range append([]string{d.Ref}, d.DependsOn...) {
			if _, ok := byRef[r]; !ok && r != b.Metadata.Component.Ref {
				t.Errorf("the reference %q does not exist", r)
			}
		}
	}
	const postgres = "docker.io/library/postgres"
	if got := deps["emergencycompany"]; !slices.Equal(got, []string{"usb-image", postgres, "emergencycompany#pkg:github/ipxe/wimboot@v2.8.0"}) {
		t.Errorf("the release's parts: %q", got)
	}
	if got := deps["usb-image#pkg:deb/ubuntu/bash@5.2"]; !slices.Equal(got, []string{"usb-image#pkg:deb/ubuntu/libc6@2.39"}) {
		t.Errorf("what bash depends on: %q", got)
	}
	if got := deps[postgres]; !slices.Equal(got, []string{postgres + "#pkg:deb/ubuntu/bash@5.2"}) {
		t.Errorf("what the container contains: %q", got)
	}
}

func TestBuildFailsWhenSomethingIsMissing(t *testing.T) {
	cases := map[string]struct {
		change func(*Release)
		want   string
	}{
		"empty scan":     {func(r *Release) { r.Parts[1].BOM = scan(Component{Type: "file", Name: "/x"}) }, "found no packages"},
		"only the OS":    {func(r *Release) { r.Parts[1].BOM = scan(Component{Type: "operating-system", Name: "alpine"}) }, "found no packages"},
		"unused module":  {func(r *Release) { r.Modules["example.com/renamed"] = "v1" }, "example.com/renamed"},
		"wrong format":   {func(r *Release) { r.Parts[0].BOM.SpecVersion = "1.2" }, "expected CycloneDX"},
		"same part":      {func(r *Release) { r.Parts[1] = r.Parts[0] }, "exists twice"},
		"no version":     {func(r *Release) { r.Version = "" }, "version is missing"},
		"nothing at all": {func(r *Release) { r.Parts = nil }, "no parts"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := testRelease(t)
			c.change(&r)
			if _, err := Build(r); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("expected an error with %q, got %v", c.want, err)
			}
		})
	}
}

func TestContainer(t *testing.T) {
	cases := []struct{ ref, name, version, purl string }{
		{"docker.io/library/postgres:16-alpine", "docker.io/library/postgres", "16-alpine", "pkg:docker/postgres@16-alpine"},
		{"docker.io/stalwartlabs/stalwart:v1.3", "docker.io/stalwartlabs/stalwart", "v1.3", "pkg:docker/stalwartlabs/stalwart@v1.3"},
		{"ghcr.io/clbi/x/samba:latest", "ghcr.io/clbi/x/samba", "latest", "pkg:docker/clbi/x/samba@latest?repository_url=ghcr.io"},
	}
	for _, c := range cases {
		got, err := Container(c.ref, "sha256:abc")
		if err != nil || got.Name != c.name || got.Version != c.version || got.PURL != c.purl {
			t.Errorf("%s: %+v, %v", c.ref, got, err)
		}
	}
	for _, bad := range []string{"postgres", "docker.io/library/postgres", "localhost:5000/x", "docker.io/x@sha256:abc"} {
		if _, err := Container(bad, ""); err == nil {
			t.Errorf("%s should not be accepted", bad)
		}
	}
}
