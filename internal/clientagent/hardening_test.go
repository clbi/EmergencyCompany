package clientagent

import (
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/clientapi"
)

func TestHardenDue(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := &clientapi.Hardening{SHA256: "new"}
	for name, c := range map[string]struct {
		last clientapi.HardeningResult
		want bool
	}{
		"never run":          {clientapi.HardeningResult{}, true},
		"new script":         {clientapi.HardeningResult{SHA256: "old", Applied: now}, true},
		"just run":           {clientapi.HardeningResult{SHA256: "new", Applied: now.Add(-time.Hour)}, false},
		"a day ago":          {clientapi.HardeningResult{SHA256: "new", Applied: now.Add(-25 * time.Hour)}, true},
		"error, just now":    {clientapi.HardeningResult{SHA256: "new", Applied: now.Add(-10 * time.Minute), Error: "x"}, false},
		"error, an hour ago": {clientapi.HardeningResult{SHA256: "new", Applied: now.Add(-61 * time.Minute), Error: "x"}, true},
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
				t.Fatalf("%q lacks characters from %q", p, set)
			}
		}
	}
}
