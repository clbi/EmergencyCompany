// Package hostusage measures how much of the machine's CPU and memory is in use.
package hostusage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// Interval is the time each CPU measurement covers.
const Interval = 5 * time.Second

// Sampler measures the usage in the background, so that everyone who asks gets
// the CPU load over the same interval without waiting for it.
type Sampler struct {
	// Proc is the proc file system; empty means /proc.
	Proc string

	mu   sync.Mutex
	prev cpuTimes
	last *agentapi.Usage
}

// Run measures every Interval until ctx is done.
func (s *Sampler) Run(ctx context.Context) {
	s.sample()
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sample()
		}
	}
}

// Usage gives the latest measurement, or nil if there is none yet or the
// latest one failed.
func (s *Sampler) Usage() *agentapi.Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return nil
	}
	u := *s.last
	return &u
}

func (s *Sampler) sample() {
	proc := s.Proc
	if proc == "" {
		proc = "/proc"
	}
	cur, cpuErr := readFile(filepath.Join(proc, "stat"), parseCPU)
	mem, memErr := readFile(filepath.Join(proc, "meminfo"), parseMemory)

	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.prev
	s.prev = cur
	s.last = nil
	// The first measurement has nothing to compare the CPU times with.
	if cpuErr != nil || memErr != nil || prev.total == 0 || cur.total <= prev.total {
		return
	}
	// iowait can go backwards, so the result is kept within 0–100.
	busy := 100 * (1 - (float64(cur.idle)-float64(prev.idle))/float64(cur.total-prev.total))
	s.last = &agentapi.Usage{CPUPercent: min(max(busy, 0), 100), MemoryUsedMB: mem.UsedMB}
}

// Memory is the machine's memory. Used is what programs hold; the kernel's
// file cache, which is given back when needed, does not count.
type Memory struct {
	TotalMB, UsedMB int
}

// ReadMemory reads the machine's memory from /proc/meminfo.
func ReadMemory() (Memory, error) { return readFile("/proc/meminfo", parseMemory) }

// cpuTimes are the CPU times since boot, summed over all CPUs.
type cpuTimes struct{ total, idle uint64 }

func readFile[T any](path string, parse func(io.Reader) (T, error)) (T, error) {
	f, err := os.Open(path)
	if err != nil {
		var zero T
		return zero, err
	}
	defer func() { _ = f.Close() }()
	return parse(f)
}

func parseCPU(r io.Reader) (cpuTimes, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		return cpuTimes{}, err
	}
	// cpu user nice system idle iowait irq softirq steal guest guest_nice
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return cpuTimes{}, fmt.Errorf("unexpected CPU line %q", line)
	}
	var t cpuTimes
	// guest and guest_nice are already part of user and nice.
	for i, v := range f[1:9] {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return cpuTimes{}, err
		}
		t.total += n
		if i == 3 || i == 4 {
			t.idle += n
		}
	}
	return t, nil
}

func parseMemory(r io.Reader) (Memory, error) {
	total, available := -1, -1
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 2 {
			continue
		}
		var dst *int
		switch f[0] {
		case "MemTotal:":
			dst = &total
		case "MemAvailable:":
			dst = &available
		default:
			continue
		}
		kb, err := strconv.Atoi(f[1])
		if err != nil {
			return Memory{}, err
		}
		*dst = kb
	}
	if err := s.Err(); err != nil {
		return Memory{}, err
	}
	if total < 0 || available < 0 {
		return Memory{}, errors.New("MemTotal or MemAvailable is missing")
	}
	return Memory{TotalMB: total / 1024, UsedMB: (total - available) / 1024}, nil
}
