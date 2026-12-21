package osupdate

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func touch(t *testing.T, root, rel, body string, mod time.Time) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if !mod.IsZero() {
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRead(t *testing.T) {
	root := t.TempDir()
	if s := Read(root); s.Apt || s.RebootRequired || !s.LastUpgrade.IsZero() {
		t.Fatalf("tom rot: %+v", s)
	}
	up := time.Date(2026, 12, 19, 4, 12, 0, 0, time.UTC)
	touch(t, root, aptGet, "", time.Time{})
	touch(t, root, upgradeStamp, "", up)
	touch(t, root, refreshStamp, "", up.Add(-time.Hour))
	touch(t, root, rebootRequired, "*** System restart required ***\n", time.Time{})
	touch(t, root, rebootPkgs, "libc6\nlibssl3t64\nlibc6\n", time.Time{})
	s := Read(root)
	if !s.Apt || !s.LastUpgrade.Equal(up) || !s.LastRefresh.Equal(up.Add(-time.Hour)) || !s.RebootRequired {
		t.Fatalf("läge: %+v", s)
	}
	if want := []string{"libc6", "libssl3t64"}; !reflect.DeepEqual(s.RebootPackages, want) {
		t.Fatalf("paket %v, vill ha %v", s.RebootPackages, want)
	}
}

func TestStale(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	if Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("en maskin utan apt ska inte räknas som för gammal")
	}
	touch(t, root, aptGet, "", time.Time{})
	if !Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("apt som aldrig körts ska vara för gammalt")
	}
	touch(t, root, upgradeStamp, "", now.Add(-24*time.Hour))
	if Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("uppdaterad i går ska inte vara för gammalt")
	}
	touch(t, root, upgradeStamp, "", now.Add(-4*24*time.Hour))
	if !Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("fyra dygn ska vara för gammalt")
	}
}
