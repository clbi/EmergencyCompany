package osupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// UpgradeTimeout is how long the security updates may take, with the wait for
// apt's own nightly run.
const UpgradeTimeout = 2 * time.Hour

// upgradeLog is the output of the latest run.
const upgradeLog = "/var/log/ec-security-updates.log"

// upgradeScript fetches the package lists and installs the security updates as
// apt's nightly run does, but whatever the time was of the latest one. If the
// lists cannot be fetched, what is already known is installed anyway. The lock
// is the one that apt's nightly run takes.
const upgradeScript = `exec >` + upgradeLog + ` 2>&1
export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive
exec 9>/var/lib/apt/daily_lock
flock -w 3600 9 || { echo "another update is still running"; exit 1; }
failed=0
if apt-get -q -y -o APT::Update::Error-Mode=any update 9>&-; then
	mkdir -p /var/lib/apt/periodic
	touch /var/lib/apt/periodic/update-success-stamp
else
	failed=1
	lists=$(tail -n 5 ` + upgradeLog + `)
fi
unattended-upgrade -v 9>&- || failed=1
[ -z "${lists:-}" ] || printf 'The package lists could not be fetched:\n%s\n' "$lists"
exit $failed
`

// Upgrader installs the security updates at the conductor's request (ADR 0039).
// The nightly run by apt's own timer goes on besides.
type Upgrader struct {
	Log *slog.Logger
	// run is replaced in tests.
	run func(context.Context) error

	mu      sync.Mutex
	running bool
	err     string
}

// Start installs the security updates in the background, unless it is already
// being done.
func (u *Upgrader) Start(ctx context.Context) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.running {
		return
	}
	u.running = true
	run := u.run
	if run == nil {
		run = upgrade
	}
	go func() {
		ctx, cancel := context.WithTimeout(ctx, UpgradeTimeout)
		defer cancel()
		err := run(ctx)
		u.mu.Lock()
		defer u.mu.Unlock()
		u.running, u.err = false, ""
		if err != nil {
			u.err = err.Error()
			u.Log.Warn("the security updates could not be installed", "error", err)
			return
		}
		u.Log.Info("the security updates are installed")
	}()
}

// Status fills in how it goes.
func (u *Upgrader) Status(s *agentapi.UpdateStatus) {
	u.mu.Lock()
	defer u.mu.Unlock()
	s.Upgrading, s.UpgradeError = u.running, u.err
}

// upgrade runs the script in a unit of its own, so that it is not stopped halfway
// if the agent restarts.
func upgrade(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "systemd-run", "--quiet", "--collect", "--wait", "--unit=ec-security-updates",
		"--description=Security updates at the conductor's request", "/bin/sh", "-c", upgradeScript).CombinedOutput()
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return err
	}
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return errors.New(msg) // from systemd-run itself
	}
	b, rerr := os.ReadFile(upgradeLog)
	if rerr != nil {
		return err
	}
	return fmt.Errorf("%s (see %s)", tail(string(b)), upgradeLog)
}

// tail is the last lines of a log, short enough for a web page.
func tail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	lines = lines[max(0, len(lines)-6):]
	r := []rune(strings.Join(lines, "\n"))
	return string(r[max(0, len(r)-600):])
}
