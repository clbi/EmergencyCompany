package addresses

import "testing"

func TestParse(t *testing.T) {
	s, err := Config{Card: "br0", Network: "10.20.0.0/24", Addresses: []string{"10.20.0.12"}, Release: []string{"10.20.0.10"}}.Parse()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Add) != 1 || s.Add[0].String() != "10.20.0.12/24" || len(s.Release) != 1 || s.Release[0].String() != "10.20.0.10/24" {
		t.Fatalf("%+v", s)
	}
	for _, bad := range []Config{
		{Card: "br0", Network: "10.20.0.0/24", Addresses: []string{"10.30.0.12"}},
		{Card: "br0; rm", Network: "10.20.0.0/24"},
		{Card: "br0", Network: "nät"},
		{Card: "br0", Network: "10.20.0.0/24", Addresses: []string{"10.20.0.12"}, Release: []string{"10.20.0.12"}},
		{Card: "br0", Network: "10.20.0.0/24", Addresses: []string{"10.20.0.0"}},
	} {
		if _, err := bad.Parse(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
