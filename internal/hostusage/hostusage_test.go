package hostusage

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestSampler(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("meminfo", "MemTotal:       8388608 kB\nMemFree:          100000 kB\nMemAvailable:    6291456 kB\n")
	write("stat", "cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n")
	s := &Sampler{Proc: dir}
	s.sample()
	if u := s.Usage(); u != nil {
		t.Fatalf("one measurement cannot give a CPU load: %+v", u)
	}

	// 200 ticks later, 150 of them idle or waiting for disk. The guest time
	// is already part of user and must not be counted twice.
	write("stat", "cpu  140 0 110 800 150 0 0 0 90 0\n")
	s.sample()
	u := s.Usage()
	if u == nil || math.Abs(u.CPUPercent-25) > 0.01 || u.MemoryUsedMB != 2048 {
		t.Fatalf("usage: %+v", u)
	}

	// An old value must not be shown as current when the measurement fails.
	write("stat", "nonsense\n")
	s.sample()
	if u := s.Usage(); u != nil {
		t.Fatalf("failed measurement gave %+v", u)
	}
}
