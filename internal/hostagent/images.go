package hostagent

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ImageUpdater pulls the workloads' images again every night and reports
// which workloads are waiting for a restart (ADR 0021). The conductor restarts
// them in the maintenance window.
type ImageUpdater struct {
	C interface {
		Pull(ctx context.Context) ([]string, error)
		Pending(ctx context.Context) ([]string, error)
	}
	Log *slog.Logger
	// Hour is the hour of the pull, by default 4 (the same night as the
	// security updates, after the backup).
	Hour int

	pulling sync.Mutex // one pull at a time
	mu      sync.Mutex
	pending []string
	checked time.Time
}

// Run pulls the images every night until ctx is cancelled.
func (u *ImageUpdater) Run(ctx context.Context) {
	for {
		now := time.Now()
		next := time.Date(now.Year(), now.Month(), now.Day(), u.Hour, 0, 0, 0, now.Location())
		if u.Hour == 0 {
			next = next.Add(4 * time.Hour)
		}
		if !next.After(now) {
			next = next.AddDate(0, 0, 1)
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		_, _ = u.PullOnce(ctx)
	}
}

// PullOnce pulls the images now and gives the workloads that wait for a restart.
// An image that could not be pulled does not stop the others.
func (u *ImageUpdater) PullOnce(ctx context.Context) ([]string, error) {
	u.pulling.Lock()
	defer u.pulling.Unlock()
	changed, err := u.C.Pull(ctx)
	if err != nil {
		// Without internet this is expected; the conductor does not show it as an error.
		u.Log.Warn("cannot download new container images", "error", err)
	}
	if len(changed) > 0 {
		u.Log.Info("new container images downloaded, the services restart in the maintenance window", "images", strings.Join(changed, " "))
	}
	u.Forget()
	return u.Pending(ctx), err
}

// Pending returns the workloads waiting for a restart. The answer is kept for a minute,
// because the conductor's Computers page asks often.
func (u *ImageUpdater) Pending(ctx context.Context) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if time.Since(u.checked) < time.Minute {
		return u.pending
	}
	p, err := u.C.Pending(ctx)
	if err != nil {
		u.Log.Warn("cannot see which services are waiting for a restart", "error", err)
	}
	u.pending, u.checked = p, time.Now()
	return p
}

// Forget forgets the saved answer, after a restart.
func (u *ImageUpdater) Forget() {
	u.mu.Lock()
	u.checked = time.Time{}
	u.mu.Unlock()
}
