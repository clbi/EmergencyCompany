package vardagent

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ImageUpdater hämtar arbetslasternas avbilder på nytt varje natt och säger
// vilka arbetslaster som väntar på omstart (ADR 0021). Dirigenten startar
// om dem i underhållsfönstret.
type ImageUpdater struct {
	C interface {
		Pull(ctx context.Context) ([]string, error)
		Pending(ctx context.Context) ([]string, error)
	}
	Log *slog.Logger
	// Hour är klockslaget för hämtningen, standard 4 (samma natt som
	// säkerhetsuppdateringarna, efter backupen).
	Hour int

	mu      sync.Mutex
	pending []string
	checked time.Time
}

// Run hämtar avbilderna varje natt tills ctx avbryts.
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
		u.PullOnce(ctx)
	}
}

// PullOnce hämtar avbilderna nu.
func (u *ImageUpdater) PullOnce(ctx context.Context) {
	changed, err := u.C.Pull(ctx)
	if err != nil {
		// Utan internet är det väntat; dirigenten visar det inte som fel.
		u.Log.Warn("cannot download new container images", "error", err)
	}
	if len(changed) > 0 {
		u.Log.Info("new container images downloaded, the services restart in the maintenance window", "images", strings.Join(changed, " "))
	}
	u.mu.Lock()
	u.checked = time.Time{}
	u.mu.Unlock()
}

// Pending ger arbetslasterna som väntar på omstart. Svaret sparas en minut,
// eftersom dirigentens sida Datorer frågar ofta.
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

// Forget glömmer det sparade svaret, efter en omstart.
func (u *ImageUpdater) Forget() {
	u.mu.Lock()
	u.checked = time.Time{}
	u.mu.Unlock()
}
