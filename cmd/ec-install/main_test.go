package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/installer"
)

func TestNetworkQuestions(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		role        installer.Role
		prompt      string
		summary     string
		dns         string
	}{
		{"both roles, defaults", "\n\n\n", installer.ConductorAndHost, "Gateway on the LAN [none]: ", "10.20.0.2/24, no gateway on the LAN", ""},
		{"host, defaults", "1\n\n\n\n", installer.Host, "Gateway on the LAN [none]: ", "10.20.0.2/24, no gateway on the LAN", ""},
		{"conductor, defaults", "1\n\n\n\n", installer.Conductor, "Gateway on the LAN [10.20.0.1]: ", "10.20.0.3/24 via 10.20.0.1", "10.20.0.1"},
		{"conductor, none", "1\n\n-\nNone\n", installer.Conductor, "DNS server on the LAN [none]: ", "10.20.0.3/24, no gateway on the LAN", ""},
		{"invalid answers are asked again", "1\n\nx\n10.20.0.9\ny\n10.20.0.8\n", installer.Conductor, "Invalid address.", "10.20.0.3/24 via 10.20.0.9", "10.20.0.8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			u := &ui{in: bufio.NewReader(strings.NewReader(tc.input)), out: &out}
			n, err := u.network(tc.role)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.prompt) || !strings.Contains(out.String(), "not for the internet (WAN)") {
				t.Errorf("the questions lack %q or the explanation:\n%s", tc.prompt, out.String())
			}
			if got := describe(n); got != tc.summary {
				t.Errorf("summary %q, want %q", got, tc.summary)
			}
			var dns string
			if len(n.DNS) > 0 {
				dns = n.DNS[0].String()
			}
			if dns != tc.dns {
				t.Errorf("DNS %q, want %q", dns, tc.dns)
			}
		})
	}
}
