package sambaad

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNextNames(t *testing.T) {
	for host, want := range map[string][]string{
		"dc1": {"dc2", "dc3"},
		"ad":  {"ad2", "ad3"},
		"dc9": {"dc10", "dc11"},
	} {
		if got := nextNames(host, 2); !slices.Equal(got, want) {
			t.Errorf("%s: %v, vill ha %v", host, got, want)
		}
	}
}

// Samba refuses a name that already exists in the backup and leaves a half
// directory; then the next name is tried.
func TestRestoreTriesNextName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "samba")
	var names []string
	s := &Samba{Dir: dir, Realm: "ad.exempel.se", Run: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
		var server string
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "--newservername="); ok {
				server = v
			}
		}
		names = append(names, server)
		if err := os.MkdirAll(filepath.Join(dir, "private"), 0o755); err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(dir, "private", "halv")); err == nil {
			return nil, errors.New("target directory is not empty")
		}
		if server == "dc2" {
			_ = os.WriteFile(filepath.Join(dir, "private", "halv"), nil, 0o644)
			return nil, errors.New("entry CN=DC2,OU=Domain Controllers already exists")
		}
		return nil, os.WriteFile(filepath.Join(dir, "private", "sam.ldb"), nil, 0o644)
	}}
	name, err := s.Restore(context.Background(), "/data/aterstall/samba-backup-1.tar.bz2", "dc1", "10.20.0.17")
	if err != nil {
		t.Fatal(err)
	}
	if name != "dc3" || !slices.Equal(names, []string{"dc2", "dc3"}) || !s.Provisioned() {
		t.Fatalf("namn %s, provade %v", name, names)
	}
}

func TestRestoreFile(t *testing.T) {
	dir := t.TempDir()
	if RestoreFile(dir) != "" {
		t.Fatal("file without backup")
	}
	for _, f := range []string{"samba-backup-2026-12-19T01-00-00.tar.bz2", "samba-backup-2026-12-20T01-00-00.tar.bz2", "annat.txt"} {
		_ = os.WriteFile(filepath.Join(dir, f), nil, 0o644)
	}
	if got := filepath.Base(RestoreFile(dir)); got != "samba-backup-2026-12-20T01-00-00.tar.bz2" {
		t.Fatal(got)
	}
}
