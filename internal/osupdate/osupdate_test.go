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
		t.Fatalf("state: %+v", s)
	}
	if want := []string{"libc6", "libssl3t64"}; !reflect.DeepEqual(s.RebootPackages, want) {
		t.Fatalf("paket %v, vill ha %v", s.RebootPackages, want)
	}
}

func TestReadKernel(t *testing.T) {
	root := t.TempDir()
	touch(t, root, kernelRunning, "6.8.0-90-generic\n", time.Time{})
	s := Read(root)
	if s.Kernel != "6.8.0-90-generic" || s.KernelInstalled != "" || s.KernelFailed() {
		t.Fatalf("kernel from the USB stick: %+v", s)
	}
	touch(t, root, kernelInstalled, "6.8.0-94-generic\n", time.Time{})
	touch(t, root, rebootRequired, "", time.Time{})
	if s := Read(root); s.KernelInstalled != "6.8.0-94-generic" || s.KernelFailed() {
		t.Fatalf("waiting for restart: %+v", s)
	}
	if err := os.Remove(filepath.Join(root, rebootRequired)); err != nil {
		t.Fatal(err)
	}
	if s := Read(root); !s.KernelFailed() {
		t.Fatalf("restarted with the old kernel but does not count as failed: %+v", s)
	}
	touch(t, root, kernelRunning, "6.8.0-94-generic\n", time.Time{})
	if s := Read(root); s.KernelFailed() {
		t.Fatalf("runs the new kernel: %+v", s)
	}
}

func TestStale(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	if Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("a machine without apt should not count as too old")
	}
	touch(t, root, aptGet, "", time.Time{})
	if !Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("apt that never ran should be too old")
	}
	touch(t, root, installed, "vard\n", now.Add(-time.Hour))
	if Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("a machine installed an hour ago should not be too old")
	}
	touch(t, root, installed, "vard\n", now.Add(-4*24*time.Hour))
	if !Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("a machine installed four days ago without any updates should be too old")
	}
	touch(t, root, upgradeStamp, "", now.Add(-24*time.Hour))
	if Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("updated yesterday should not be too old")
	}
	touch(t, root, upgradeStamp, "", now.Add(-4*24*time.Hour))
	if !Stale(Read(root), now, 72*time.Hour) {
		t.Fatal("four days should be too old")
	}
}
