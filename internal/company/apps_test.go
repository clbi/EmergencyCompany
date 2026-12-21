package company

import (
	"slices"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/conductor"
)

const appsExample = exempel + `varder: [{namn: vard1}, {namn: vard2}]
apps:
  - name: wiki
    image: ghcr.io/contoso/wiki:1.2
    port: 8080
    data: /var/lib/wiki
    owner: 1000
    env: {LANG: sv}
    secrets: {DB_PASSWORD: wiki-db}
    args: [serve, --verbose]
    host: vard2
  - name: feed
    image: docker.io/library/redis:7
    ports: [{port: 6379}, {proto: udp, port: 5000, container: 500}]
`

func parseApps(t *testing.T, y string) *Description {
	t.Helper()
	f, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestApps(t *testing.T) {
	f := parseApps(t, appsExample)
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g := parseApps(t, string(b))
	if !Equal(f, g) || len(g.Apps) != 2 || g.Apps[0].Name != "feed" {
		t.Fatalf("the apps changed by being written and read:\n%s", b)
	}
	w := g.Apps[1]
	if w.Registry() != "ghcr.io" || w.Secrets["DB_PASSWORD"] != "wiki-db" || w.Host != "vard2" || !slices.Equal(w.Args, []string{"serve", "--verbose"}) {
		t.Fatalf("wiki = %+v", w)
	}
	if p := g.Apps[0].Ports; p[0].Protocol()+p[1].Protocol() != "tcpudp" {
		t.Fatalf("ports = %+v", p)
	}
}

func TestAppsInvalid(t *testing.T) {
	app := func(s string) string { return exempel + "varder: [{namn: vard1}]\napps:\n  - {" + s + "}\n" }
	for name, c := range map[string]struct{ y, want string }{
		"no registry":       {app("name: wiki, image: 'wiki:1'"), "image"},
		"privileged":        {app("name: wiki, image: ghcr.io/a/b, privileged: true"), "privileged"},
		"bad name":          {app("name: Wiki_1, image: ghcr.io/a/b"), "name"},
		"reserved name":     {app("name: git, image: ghcr.io/a/b"), "used by the environment"},
		"DNS record":        {app("name: intranat, image: ghcr.io/a/b, port: 80"), "DNS record"},
		"host's name":       {app("name: vard1, image: ghcr.io/a/b, port: 80"), "host has the same name"},
		"reserved port":     {app("name: wiki, image: ghcr.io/a/b, ports: [{port: 443}]"), "tcp/443"},
		"data over /etc":    {app("name: wiki, image: ghcr.io/a/b, data: /etc"), "/etc"},
		"data with ..":      {app("name: wiki, image: ghcr.io/a/b, data: /var/../etc"), "data"},
		"bad variable":      {app("name: wiki, image: ghcr.io/a/b, env: {'A B': x}"), "A B"},
		"env and secrets":   {app("name: wiki, image: ghcr.io/a/b, env: {A: x}, secrets: {A: y}"), "both"},
		"sign-in, no port":  {app("name: wiki, image: ghcr.io/a/b, signIn: {redirects: [/cb]}"), "signIn needs port"},
		"sign-in elsewhere": {app("name: wiki, image: ghcr.io/a/b, port: 80, signIn: {redirects: ['https://evil.example/cb']}"), "redirects"},
		"twice":             {app("name: wiki, image: ghcr.io/a/b") + "  - {name: wiki, image: ghcr.io/a/c}\n", "twice"},
		"same port": {app("name: a, image: ghcr.io/a/b, ports: [{port: 9000}]") +
			"  - {name: b, image: ghcr.io/a/b, ports: [{port: 9000}]}\n", "already used"},
	} {
		if _, err := Parse([]byte(c.y)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same port on another host, or as udp, is fine.
	parseApps(t, exempel+"varder: [{namn: vard2}]\napps:\n  - {name: a, image: ghcr.io/a/b, ports: [{port: 9000}, {port: 9000, proto: udp}]}\n"+
		"  - {name: b, image: ghcr.io/a/b, host: vard2, ports: [{port: 9000}]}\n")
}

// An app can never take a name that one of the company's services has.
func TestReservedAppNames(t *testing.T) {
	for _, n := range conductor.ServiceNames {
		if !slices.Contains(ReservedNames, string(n)) {
			t.Errorf("%s is not reserved", n)
		}
	}
}

func TestAppsDiffAndMerge(t *testing.T) {
	base := parseApps(t, appsExample)
	ours, theirs := base.Copy(), base.Copy()
	i := slices.IndexFunc(ours.Apps, func(a App) bool { return a.Name == "wiki" })
	ours.Apps[i].Image = "ghcr.io/contoso/wiki:1.3"
	theirs.Apps = append(theirs.Apps, App{Name: "intra", Image: "ghcr.io/contoso/intra:1", Port: 80})
	if base.Apps[i].Image != "ghcr.io/contoso/wiki:1.2" {
		t.Fatal("the copy shares its apps")
	}

	d := Diff(base, ours)
	if len(d) != 1 || d[0].Path != "apps.wiki" || d[0].Fixed || !strings.Contains(d[0].Description, "from ghcr.io/contoso/wiki:1.2 to ghcr.io/contoso/wiki:1.3") {
		t.Fatalf("new image: %+v", d)
	}
	if d := Diff(base, theirs); len(d) != 1 || d[0].Path != "apps.intra" || !strings.Contains(d[0].Description, "ghcr.io/contoso/intra:1") {
		t.Fatalf("new app: %+v", d)
	}
	m, err := Merge(base, ours, theirs)
	if err != nil || len(m.Apps) != 3 {
		t.Fatalf("merged: %+v %v", m, err)
	}
	theirs.Apps[slices.IndexFunc(theirs.Apps, func(a App) bool { return a.Name == "wiki" })].Port = 9090
	if _, err := Merge(base, ours, theirs); err == nil || !strings.Contains(err.Error(), "apps.wiki") {
		t.Fatalf("both changed wiki: %v", err)
	}
}

// Only a change of the sign-in touches the identity service.
func TestAppSignInDiff(t *testing.T) {
	paths := func(a, b []App) (out []string) {
		for _, c := range diffApps(a, b) {
			out = append(out, c.Path)
		}
		return out
	}
	with := App{Name: "wiki", Image: "ghcr.io/a/b:1", Port: 80, SignIn: &AppSignIn{Redirects: []string{"/cb"}}}
	newer := with
	newer.Image = "ghcr.io/a/b:2"
	if p := paths(nil, []App{with}); !slices.Equal(p, []string{"apps.wiki", "signIn.wiki"}) {
		t.Errorf("added: %v", p)
	}
	if p := paths([]App{with}, []App{newer}); !slices.Equal(p, []string{"apps.wiki"}) {
		t.Errorf("new image: %v", p)
	}
	if p := paths([]App{with}, nil); !slices.Equal(p, []string{"apps.wiki", "signIn.wiki"}) {
		t.Errorf("removed: %v", p)
	}
}
