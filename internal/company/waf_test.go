package company

import (
	"strings"
	"testing"
)

const wafFile = `version: 2
company: {name: Contoso AB, domain: contoso.se}
network: {subnet: 10.20.0.0/24}
apps:
  - {name: wiki, image: ghcr.io/a/wiki, port: 80}
  - {name: db, image: ghcr.io/a/db}
`

func TestWAF(t *testing.T) {
	f, err := Parse([]byte(wafFile))
	if err != nil {
		t.Fatal(err)
	}
	if !f.WAF.On() || f.WAF.ModeOf("wiki") != WAFBlock || f.WAF.ModeOf("cccp") != WAFDetect {
		t.Fatalf("defaults: %+v", f.WAF)
	}
	g, err := Parse([]byte(wafFile + "waf: {mode: detect, apps: {wiki: 'off', cccp: block}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g.WAF.ModeOf("wiki") != WAFOff || g.WAF.ModeOf("cccp") != WAFBlock || g.WAF.ModeOf("id") != WAFDetect || !g.WAF.On() {
		t.Fatalf("%+v", g.WAF)
	}
	var paths []string
	for _, c := range Diff(f, g) {
		paths = append(paths, c.Path)
	}
	if s := strings.Join(paths, " "); !strings.Contains(s, "waf.mode") || !strings.Contains(s, "waf.apps.wiki") {
		t.Fatalf("diff: %s", s)
	}
	for _, bad := range []string{"waf: {mode: on}", "waf: {apps: {wiki: maybe}}", "waf: {apps: {nothere: block}}"} {
		if _, err := Parse([]byte(wafFile + bad + "\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if (App{Port: 80, Ports: []AppPort{{Port: 1883}}}).BehindWAF() || !(App{Port: 80}).BehindWAF() {
		t.Error("an app with other ports keeps the host's address")
	}
}
