package socd

import (
	"strings"
	"testing"
)

func TestArgs(t *testing.T) {
	a, err := Args(Config{Syslog: "10.20.0.15:6514", Web: "10.20.0.15:443", Origin: "https://soc.exempel.se"}, "/etc/ec", "/data")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(a, " ")
	for _, want := range []string{"serve ", "-tls 10.20.0.15:6514", "-client-ca /etc/ec/ca.crt", "-web 10.20.0.15:443",
		"-web-origin https://soc.exempel.se", "-web-password-file /etc/ec/web-password", "-rules /data/rules", "-retention-days 90", "-udp  "} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	oidc := &OIDC{Issuer: "https://id.exempel.se", ClientID: "socd", Groups: []string{"admins"}}
	a, err = Args(Config{Syslog: "10.20.0.15:6514", Origin: "https://soc.exempel.se", OIDC: oidc}, "/etc/ec", "/data")
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(a, " ")
	if want := "-oidc-origin https://soc.exempel.se -oidc-issuer https://id.exempel.se -oidc-client-id socd " +
		"-oidc-client-secret-file /etc/ec/oidc-secret -oidc-ca /etc/ec/ca.crt -oidc-groups admins"; !strings.Contains(got, want) {
		t.Errorf("missing %q in %s", want, got)
	}
	if strings.Contains(got, "-web-origin") {
		t.Errorf("socd's own passkeys are on: %s", got)
	}
	for _, bad := range []Config{
		{Syslog: "10.20.0.15:6514", OIDC: oidc},
		{Syslog: "10.20.0.15:6514", Origin: "https://soc.exempel.se", OIDC: &OIDC{Issuer: "https://id.exempel.se", ClientID: "socd"}},
		{},
		{Syslog: "10.20.0.15"},
		{Syslog: "10.20.0.15:6514", Web: "x"},
		{Syslog: "10.20.0.15:6514", Origin: "http://soc.exempel.se"},
		{Syslog: "10.20.0.15:6514", Origin: "https://soc.exempel.se/x"},
		{Syslog: "10.20.0.15:6514", RetentionDays: -1},
	} {
		if _, err := Args(bad, "/etc/ec", "/data"); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
