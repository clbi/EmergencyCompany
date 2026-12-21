package klientagent

import (
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

func TestHardenDue(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := &klientapi.Hardening{SHA256: "ny"}
	for name, c := range map[string]struct {
		last klientapi.HardeningResult
		want bool
	}{
		"aldrig körd":         {klientapi.HardeningResult{}, true},
		"nytt skript":         {klientapi.HardeningResult{SHA256: "gammal", Applied: now}, true},
		"nyss körd":           {klientapi.HardeningResult{SHA256: "ny", Applied: now.Add(-time.Hour)}, false},
		"ett dygn sedan":      {klientapi.HardeningResult{SHA256: "ny", Applied: now.Add(-25 * time.Hour)}, true},
		"fel, nyss":           {klientapi.HardeningResult{SHA256: "ny", Applied: now.Add(-10 * time.Minute), Error: "x"}, false},
		"fel, en timme sedan": {klientapi.HardeningResult{SHA256: "ny", Applied: now.Add(-61 * time.Minute), Error: "x"}, true},
	} {
		if got := hardenDue(c.last, h, now); got != c.want {
			t.Errorf("%s: %v, ville ha %v", name, got, c.want)
		}
	}
}

func TestNewPassword(t *testing.T) {
	for i := 0; i < 50; i++ {
		p, err := newPassword(24)
		if err != nil || len(p) != 24 {
			t.Fatalf("%q %v", p, err)
		}
		for _, set := range []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.!+=#"} {
			if !strings.ContainsAny(p, set) {
				t.Fatalf("%q saknar tecken ur %q", p, set)
			}
		}
	}
}
