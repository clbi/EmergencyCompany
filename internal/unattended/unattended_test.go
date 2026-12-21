package unattended

import (
	"strings"
	"testing"
)

// The same case as in unattended-installer's tests of Expand-AnswerTemplate.
func TestExpand(t *testing.T) {
	tmpl := "{{#each items}}\n{{#if last}}\n<b>{{name}}</b>\n{{/if}}\n{{#unless last}}\n<a>{{name}}{{sep}}</a>\n{{/unless}}\n{{/each}}\nend"
	got, err := expand(tmpl, Values{"sep": "&", "items": []Values{{"name": "<1>", "last": false}, {"name": "2", "last": true}}})
	if err != nil || string(got) != "<a>&lt;1&gt;&amp;</a>\n<b>2</b>\nend\n" {
		t.Fatalf("%q %v", got, err)
	}
	for tmpl, want := range map[string]string{"{{nope}}": "nope", "{{#if nope}}\n{{/if}}": "nope", "{{#if a}}\nx": "no end"} {
		if _, err := expand(tmpl, Values{"a": 1}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", tmpl, err)
		}
	}
}

func TestCatalog(t *testing.T) {
	c := Catalog()
	if len(c) < 20 {
		t.Fatalf("%d programs", len(c))
	}
	for _, a := range c {
		if !ValidAppID(a.ID) || a.Name == "" || a.Category == "" || a.Scope != "machine" {
			t.Errorf("%+v", a)
		}
	}
	for _, bad := range []string{"", "--force", "a b", "a;b", "a\nb"} {
		if ValidAppID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !strings.Contains(InstallApps, "[switch]$MachineWide") {
		t.Error("the script lacks -MachineWide")
	}
}
