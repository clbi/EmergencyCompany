package osupdate

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestUpgrader(t *testing.T) {
	runs := 0
	result := make(chan error)
	u := &Upgrader{Log: slog.New(slog.DiscardHandler), run: func(context.Context) error { runs++; return <-result }}
	status := func() (s agentapi.UpdateStatus) { u.Status(&s); return }
	finish := func(err error) agentapi.UpdateStatus {
		t.Helper()
		result <- err
		for range 500 {
			if s := status(); !s.Upgrading {
				return s
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("never done")
		return agentapi.UpdateStatus{}
	}
	u.Start(context.Background())
	u.Start(context.Background())
	if !status().Upgrading {
		t.Fatal("does not say that it is running")
	}
	if s := finish(errors.New("no internet")); s.UpgradeError != "no internet" || runs != 1 {
		t.Fatalf("failed run: %+v, %d runs", s, runs)
	}
	u.Start(context.Background())
	if s := finish(nil); s.UpgradeError != "" {
		t.Fatalf("the old error is left: %+v", s)
	}
}

func TestUpgradeScript(t *testing.T) {
	if out, err := exec.Command("sh", "-n", "-c", upgradeScript).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := tail("1\n2\n3\n4\n5\n6\n7\n8\n"); got != "3\n4\n5\n6\n7\n8" {
		t.Fatalf("tail: %q", got)
	}
	if got := tail(strings.Repeat("å", 1000)); len([]rune(got)) != 600 {
		t.Fatalf("%d characters", len([]rune(got)))
	}
}
