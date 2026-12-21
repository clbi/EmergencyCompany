package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCheckSubnet(t *testing.T) {
	dir := []machineAddr{{Who: "dirigenten", Addr: netip.MustParseAddr("10.20.0.3"), Prefix: netip.MustParsePrefix("10.20.0.3/24")}}
	host := []machineAddr{{Who: "the host v1", Addr: netip.MustParseAddr("10.20.0.2")}}
	if s := suggestSubnet(dir, host); s != "10.20.0.0/24" {
		t.Errorf("förslag: %s", s)
	}
	if s := suggestSubnet(nil, nil); s != defaultSubnet {
		t.Errorf("förslag utan adresser: %s", s)
	}
	other := []machineAddr{{Who: "dirigenten", Addr: netip.MustParseAddr("192.168.7.3"), Prefix: netip.MustParsePrefix("192.168.7.3/24")}}
	if s := suggestSubnet(other, nil); s != "192.168.7.0/24" {
		t.Errorf("förslag i annat nät: %s", s)
	}
	if err := checkSubnet("10.20.0.0/24", dir, host); err != nil {
		t.Errorf("rätt nät: %v", err)
	}
	if err := checkSubnet("10.20.0.0/16", dir, host); err != nil {
		t.Errorf("större nät som innehåller båda: %v", err)
	}
	cases := map[string]struct {
		subnet string
		dir    []machineAddr
		host   []machineAddr
		want   string
	}{
		"dirigenten utanför": {"10.30.0.0/24", dir, nil, "the conductor was installed with the address 10.20.0.3"},
		"värden utanför":     {"10.20.0.0/24", dir, []machineAddr{{Who: "the host v1", Addr: netip.MustParseAddr("10.40.0.2")}}, "the host v1 was installed"},
		"routerns adress":    {"10.20.0.0/24", nil, []machineAddr{{Who: "the host v1", Addr: netip.MustParseAddr("10.20.0.1")}}, "which the router is to have"},
		"tjänstens adress":   {"10.20.0.0/24", nil, []machineAddr{{Who: "the host v1", Addr: netip.MustParseAddr("10.20.0.12")}}, "the service valv"},
		"i DHCP-intervallet": {"10.20.0.0/24", nil, []machineAddr{{Who: "the host v1", Addr: netip.MustParseAddr("10.20.0.150")}}, "DHCP range"},
		"ogiltigt nät":       {"8.8.8.0/24", dir, host, "private network"},
	}
	for name, c := range cases {
		err := checkSubnet(c.subnet, c.dir, c.host)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
