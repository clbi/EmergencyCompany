package sambaad

import (
	"context"
	"slices"
	"testing"
)

// The conductor's random passwords can begin with a hyphen. samba-tool then
// takes the password for an option, unless it is part of --newpassword=.
func TestJoinPasswordWithHyphen(t *testing.T) {
	const password = "-lösenord"
	set := false
	s := &Samba{Dir: t.TempDir(), Realm: "ad.exempel.se", Run: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
		if slices.Contains(args, password) {
			t.Errorf("the password is an argument of its own: %s %v", name, args)
		}
		set = set || slices.Contains(args, "--newpassword="+password)
		return []byte("S-1-5-21-1-2-3-1104 SID_USER (1)"), nil
	}}
	if err := s.CreateJoinAccount(context.Background(), password); err != nil {
		t.Fatal(err)
	}
	if !set {
		t.Error("the password was not set")
	}
}
