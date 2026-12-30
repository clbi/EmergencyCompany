package main

// The Updates page (ADR 0033): what is new, looking for new versions now
// instead of at night, and the choice between installing them by itself in the
// maintenance window or only when an administrator says so. The installation is
// the same as in the maintenance window (maintenance.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/osupdate"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/release"
)

// updatesFile is the choice and the latest update, in the state directory.
const updatesFile = "updates.json"

// pullTimeout is how long a host may take to fetch its new container images.
const pullTimeout = 9 * time.Minute

// updateRun is an update, ongoing or done.
type updateRun struct {
	Started time.Time `json:"started"`
	// Finished is zero while it runs, also while the conductor restarts.
	Finished time.Time `json:"finished,omitzero"`
	// By is who started it, empty for the maintenance window.
	By string `json:"by,omitempty"`
	// From and To are the conductor's version before and after. To is empty if
	// only services and machines are restarted.
	From  string      `json:"from"`
	To    string      `json:"to,omitempty"`
	Steps updateSteps `json:"stages"`
	// Progress is how much is done, 0 to 1. It never goes back, although steps
	// are added when a host says what more it needs.
	Progress float64 `json:"progress"`
	// OldSteps are what versions up to v2026.12.29 saved, the texts alone. The
	// name is kept so that such a version can read the file after a rollback.
	OldSteps []string `json:"steps"`
	Problems []string `json:"problems,omitempty"`
	// Error is why it stopped.
	Error string `json:"error,omitempty"`
}

// updateState is what is saved.
type updateState struct {
	// Ask means that new versions are only installed when an administrator
	// says so. Approved is that they said so for the next maintenance window.
	Ask      bool       `json:"ask"`
	Approved bool       `json:"approved,omitempty"`
	Last     *updateRun `json:"last,omitempty"`
	// Schedule is when to look for updates, set at ScheduleSet. Looked is when
	// that was last done.
	Schedule    schedule  `json:"schedule,omitzero"`
	ScheduleSet time.Time `json:"scheduleSet,omitzero"`
	Looked      time.Time `json:"looked,omitzero"`
	// Restarts is when the maintenance window is (ADR 0051).
	Restarts restartSchedule `json:"restarts,omitzero"`
	// Components is what the latest look for updates looked at.
	Components []component `json:"components,omitempty"`
}

// updater is the Updates page's choices and actions.
type updater struct {
	env   *Env
	log   *slog.Logger
	path  string
	maint *maintenance

	mu    sync.Mutex
	state updateState
	// run is the ongoing update, and restarting that the conductor itself is on
	// its way down, so that the update is finished by the next start.
	run        *updateRun
	restarting bool
	looking    bool
	// components is what the ongoing look for updates looks at.
	components *components
	// notes are why a host's container images could not be looked for.
	notes map[string]string
	plan  func() []plan.Status

	// upgradeSelf installs security updates on the conductor's own machine, in
	// the background. Nil if the host agent on the same machine does it.
	upgradeSelf func(context.Context)
	// rescheduled wakes Run, and poll is how often a machine that installs
	// security updates is asked.
	rescheduled chan struct{}
	poll        time.Duration
}

func newUpdater(env *Env, maint *maintenance, log *slog.Logger) *updater {
	u := &updater{env: env, log: log, maint: maint, path: filepath.Join(env.StateDir, updatesFile), notes: map[string]string{},
		rescheduled: make(chan struct{}, 1), poll: 5 * time.Second}
	b, err := os.ReadFile(u.path)
	if err == nil {
		err = json.Unmarshal(b, &u.state)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Do not install anything by itself when the choice cannot be read.
		log.Error("the choice for updates cannot be read; new versions wait for an approval", "error", err)
		u.state = updateState{Ask: true}
	}
	if r := u.state.Last; r != nil && len(r.OldSteps) > 0 {
		for _, s := range r.OldSteps {
			r.Steps = append(r.Steps, updateStep{Text: s, State: stepDone})
		}
		r.OldSteps = []string{}
	}
	// The conductor restarts last in an update; the new process sees how it went.
	if r := u.state.Last; r != nil && r.Finished.IsZero() {
		r.Finished = time.Now()
		whole := r.Steps.onlyRestartLeft()
		if r.To != "" && release.Newer(r.To, env.Programs.current) {
			r.Error = fmt.Sprintf("The update stopped before the conductor had %s. It runs %s.", r.To, env.Programs.current)
		} else if !whole {
			r.Error = "The conductor restarted before the update was done."
		}
		var err error
		if r.Error != "" {
			err = errors.New(r.Error)
		}
		r.Steps.finish(err, r.Finished)
		u.save()
	}
	maint.use = &env.Programs.use
	maint.install = u.installInWindow
	maint.next = u.nextWindow
	maint.rescheduled = make(chan struct{}, 1)
	maint.busy = u.busy
	maint.progress = u.progress
	maint.began = func(install bool) { u.begin("", install) }
	maint.ended = u.end
	if f := maint.restartSelf; f != nil {
		maint.restartSelf = func() { u.setRestarting(); f() }
	}
	if f := maint.rebootSelf; f != nil {
		maint.rebootSelf = func(ctx context.Context) error { u.setRestarting(); return f(ctx) }
	}
	return u
}

func (u *updater) setPlan(f func() []plan.Status) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.plan = f
}

// save writes the state. The caller holds mu.
func (u *updater) save() {
	b, err := json.MarshalIndent(u.state, "", "  ")
	if err == nil {
		tmp := u.path + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, u.path)
		}
	}
	if err != nil {
		u.log.Error("the state of the updates could not be saved", "error", err)
	}
}

// installInWindow says whether the next maintenance window installs new versions.
func (u *updater) installInWindow() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !u.state.Ask || u.state.Approved
}

// nextWindow is the first maintenance window after from.
func (u *updater) nextWindow(from time.Time) time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state.Restarts.orDefault().next(from)
}

func (u *updater) begin(by string, install bool) {
	to := ""
	if _, m, ok := u.env.Programs.Staged(); ok && install {
		to = m.Version
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.run = &updateRun{Started: time.Now(), By: by, From: u.env.Programs.current, To: to, Steps: updateSteps{}, OldSteps: []string{}}
	u.restarting = false
	if install {
		// An approval is for one time.
		u.state.Approved = false
	}
	u.save()
}

// progress records the steps and a problem, if any. Each change is saved, since
// the conductor may restart after any of them.
func (u *updater) progress(steps updateSteps, problem string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.run == nil {
		return
	}
	u.run.Steps = slices.Clone(steps)
	u.run.Progress = max(u.run.Progress, steps.progress())
	if problem != "" {
		u.run.Problems = append(u.run.Problems, problem)
	}
	if len(u.run.Steps) == 0 && len(u.run.Problems) == 0 {
		return
	}
	u.state.Last = u.run
	u.save()
}

func (u *updater) setRestarting() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.restarting = true
}

func (u *updater) end(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.run
	if r == nil || (err == nil && u.restarting) {
		return
	}
	u.run, u.restarting = nil, false
	if err == nil && r.By == "" && len(r.Steps) == 0 && len(r.Problems) == 0 {
		return // a maintenance window with nothing to do
	}
	r.Finished = time.Now()
	if err != nil {
		r.Error = err.Error()
	}
	u.state.Last = r
	u.save()
}

var errUpdateBusy = errors.New("an update or a search for new versions is already running")

// Run looks for updates by the schedule. A time that was missed because the
// conductor was off is made up for a quarter of an hour after the start.
func (u *updater) Run(ctx context.Context) {
	start := time.Now().Add(15 * time.Minute)
	for {
		due := u.nextLook()
		if due.Before(start) {
			due = start
		}
		t := time.NewTimer(time.Until(due))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-u.rescheduled:
			t.Stop()
			continue
		case <-t.C:
		}
		// Wait for an ongoing update.
		u.env.Programs.use.Lock()
		u.lookNow(ctx)
		u.env.Programs.use.Unlock()
	}
}

// nextLook is when to look for updates the next time. It may have passed.
func (u *updater) nextLook() time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	from := u.state.Looked
	if u.state.ScheduleSet.After(from) {
		from = u.state.ScheduleSet
	}
	return u.state.Schedule.orDefault().next(from.Local())
}

// look looks for updates in the background, at an administrator's request.
func (u *updater) look(ctx context.Context) error {
	if !u.env.Programs.use.TryLock() {
		return errUpdateBusy
	}
	u.mu.Lock()
	u.looking = true
	u.mu.Unlock()
	go func() {
		defer u.env.Programs.use.Unlock()
		u.lookNow(ctx)
	}()
	return nil
}

// lookNow looks for a new release and new container images, and has every
// machine install its security updates (ADR 0039). The caller holds
// Programs.use, so no machine is restarted meanwhile.
func (u *updater) lookNow(ctx context.Context) {
	u.mu.Lock()
	u.looking = true
	hosts := u.env.Hosts.List()
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Name
	}
	cs := newComponents(names, u.upgradeSelf != nil)
	u.components = cs
	u.mu.Unlock()
	var wg sync.WaitGroup
	var mu sync.Mutex
	notes := map[string]string{}
	for _, h := range hosts {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, err := u.pull(ctx, h.Name)
			cs.images(h.Name, res, err)
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				notes[h.Name] = err.Error()
			}
		}()
		go func() {
			defer wg.Done()
			s, err := u.upgradeHost(ctx, h.Name)
			cs.security(h.Name, s, err)
			if err != nil {
				u.log.Warn("the host could not be asked to install security updates", "host", h.Name, "error", err)
			}
		}()
	}
	if u.upgradeSelf != nil {
		u.upgradeSelf(ctx)
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := u.upgraded(ctx, func(context.Context) (agentapi.UpdateStatus, error) { return u.env.LocalUpdates(), nil })
			cs.security("", s, err)
		}()
	}
	u.env.Programs.check(ctx)
	available, kernel, _, errText := u.env.Programs.Status()
	cs.programs(u.env.Programs.current, available, kernel, errText)
	wg.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.looking, u.notes, u.components = false, notes, nil
	u.state.Components = cs.list()
	u.state.Looked = time.Now()
	u.save()
}

// upgradeHost has the host install its security updates and waits until it is
// done. How it went is in the host's own status.
func (u *updater) upgradeHost(ctx context.Context, host string) (agentapi.UpdateStatus, error) {
	c, err := u.env.Hosts.Client(host)
	if err != nil {
		return agentapi.UpdateStatus{}, err
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.SecurityUpdates(sctx); err != nil {
		return agentapi.UpdateStatus{}, err
	}
	return u.upgraded(ctx, func(ctx context.Context) (agentapi.UpdateStatus, error) {
		info, err := c.Info(ctx)
		if err != nil || info.Updates == nil {
			return agentapi.UpdateStatus{Upgrading: true}, err
		}
		return *info.Updates, nil
	})
}

// upgraded waits until a machine has installed its security updates, at most as
// long as the machine itself lets it take. A machine that does not answer for a
// while may be updating its network.
func (u *updater) upgraded(ctx context.Context, status func(context.Context) (agentapi.UpdateStatus, error)) (agentapi.UpdateStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, osupdate.UpgradeTimeout)
	defer cancel()
	for {
		if err := sleep(ctx, u.poll); err != nil {
			return agentapi.UpdateStatus{}, err
		}
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		s, err := status(sctx)
		cancel()
		if err == nil && !s.Upgrading {
			return s, nil
		}
	}
}

func (u *updater) pull(ctx context.Context, host string) (agentapi.PullResult, error) {
	c, err := u.env.Hosts.Client(host)
	if err != nil {
		return agentapi.PullResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, pullTimeout)
	defer cancel()
	res, err := c.PullImages(ctx)
	if err == nil && res.Error != "" {
		err = errors.New(res.Error)
	}
	return res, err
}

// busy gives an error if a step in the plan or a backup is running.
func (u *updater) busy(ctx context.Context) error {
	u.mu.Lock()
	steps := u.plan
	u.mu.Unlock()
	if steps != nil {
		for _, s := range steps() {
			if s.State == plan.Running {
				return fmt.Errorf("the plan is running the step %s; wait until it is done", s.Title)
			}
		}
	}
	return u.backupRunning(ctx)
}

// now installs what is new at once, in the background.
func (u *updater) now(ctx context.Context, by string) error {
	if err := u.busy(ctx); err != nil {
		return err
	}
	if !u.env.Programs.use.TryLock() {
		return errUpdateBusy
	}
	u.log.Warn("new versions are installed now, at an administrator's request", "user", by)
	u.begin(by, true)
	go func() {
		defer u.env.Programs.use.Unlock()
		err := u.maint.run(ctx, true)
		if err != nil {
			u.log.Error("the update was stopped", "error", err)
		}
		u.end(err)
	}()
	return nil
}

// backupRunning gives an error if a backup is running anywhere: restarting the
// services would break it.
func (u *updater) backupRunning(ctx context.Context) error {
	busy := errors.New("a backup is running; wait until it is done")
	if b := u.env.backups; b != nil {
		if !b.mu.TryLock() {
			return busy
		}
		b.mu.Unlock()
	}
	for _, h := range u.maint.hosts() {
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := h.C.Backup(hctx)
		cancel()
		if err == nil && st.State == agentapi.BackupRunning {
			return busy
		}
	}
	return nil
}

// updateHost is a host on the Updates page.
type updateHost struct {
	Name    string `json:"name"`
	Online  bool   `json:"online"`
	Version string `json:"version,omitempty"`
	// Pending are the services with a new version waiting for a restart.
	Pending []string `json:"pending"`
	Reboot  bool     `json:"reboot,omitempty"`
	Note    string   `json:"note,omitempty"`
	// Security is the machine's security updates.
	Security *agentapi.UpdateStatus `json:"security,omitempty"`
}

// updatesSummary is what every page asks for, to show that something is new.
type updatesSummary struct {
	Version string `json:"version"`
	// Available is a newer version that is downloaded.
	Available string `json:"available,omitempty"`
	Ask       bool   `json:"ask"`
	Approved  bool   `json:"approved"`
	Running   bool   `json:"running"`
}

type updatesView struct {
	updatesSummary
	Kernel string `json:"kernel,omitempty"`
	// Changes is what is new in Available, newest version first.
	Changes []release.Changes `json:"changes"`
	Checked time.Time         `json:"checked,omitzero"`
	Error   string            `json:"error,omitempty"`
	Looking bool              `json:"looking"`
	// Fetching is the version being downloaded right now.
	Fetching string `json:"fetching,omitempty"`
	// Fetched is how much of it, of FetchSize bytes.
	Fetched   int64 `json:"fetched,omitempty"`
	FetchSize int64 `json:"fetchSize,omitempty"`
	// Now is the conductor's clock, which the steps' times follow.
	Now         time.Time `json:"now"`
	Maintenance time.Time `json:"maintenance"`
	// Reboot means that the conductor's own machine waits for a restart.
	Reboot bool `json:"reboot,omitempty"`
	// Self is the conductor's own machine, when it is not also a host.
	Self  *agentapi.UpdateStatus `json:"self,omitempty"`
	Hosts []updateHost           `json:"hosts"`
	// Schedule is when to look for updates, and NextLook the next time.
	Schedule schedule  `json:"schedule"`
	NextLook time.Time `json:"nextLook"`
	// Restarts is when the maintenance window is.
	Restarts restartSchedule `json:"restarts"`
	// Components is what the latest look, or the ongoing one, looked at.
	Components []component `json:"components"`
	Last       *updateRun  `json:"last,omitempty"`
}

func (u *updater) summary() updatesSummary {
	available, _, _, _ := u.env.Programs.Status()
	u.mu.Lock()
	defer u.mu.Unlock()
	return updatesSummary{Version: u.env.Programs.current, Available: available, Ask: u.state.Ask, Approved: u.state.Approved, Running: u.run != nil}
}

func (u *updater) view(ctx context.Context) updatesView {
	v := updatesView{updatesSummary: u.summary(), Maintenance: u.nextWindow(time.Now()), Now: time.Now()}
	_, v.Kernel, v.Checked, v.Error = u.env.Programs.Status()
	v.Changes = u.env.Programs.Changes()
	v.Fetching, v.Fetched, v.FetchSize = u.env.Programs.Fetching()
	if v.Changes == nil {
		v.Changes = []release.Changes{}
	}
	if u.env.LocalUpdates != nil {
		s := u.env.LocalUpdates()
		v.Reboot = s.RebootRequired
		if u.upgradeSelf != nil {
			v.Self = &s
		}
	}
	v.NextLook = u.nextLook()
	u.mu.Lock()
	v.Looking = u.looking
	v.Schedule = u.state.Schedule.orDefault()
	v.Restarts = u.state.Restarts.orDefault()
	v.Components = u.state.Components
	if u.components != nil {
		v.Components = u.components.list()
	}
	if v.Components == nil {
		v.Components = []component{}
	}
	if u.state.Looked.After(v.Checked) {
		// Before the conductor last started.
		v.Checked = u.state.Looked
	}
	last := u.state.Last
	if u.run != nil {
		last = u.run
	}
	if last != nil {
		c := *last
		c.Steps, c.Problems = slices.Clone(c.Steps), slices.Clone(c.Problems)
		v.Last = &c
	}
	hs := u.env.Hosts.List()
	v.Hosts = make([]updateHost, len(hs))
	for i, h := range hs {
		v.Hosts[i] = updateHost{Name: h.Name, Pending: []string{}, Note: u.notes[h.Name]}
	}
	u.mu.Unlock()
	var wg sync.WaitGroup
	for i := range v.Hosts {
		wg.Add(1)
		go func(h *updateHost) {
			defer wg.Done()
			c, err := u.env.Hosts.Client(h.Name)
			if err != nil {
				h.Note = err.Error()
				return
			}
			hctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			info, err := c.Info(hctx)
			if err != nil {
				return
			}
			h.Online, h.Version = true, info.Version
			if info.Updates != nil {
				h.Pending = append(h.Pending, info.Updates.PendingWorkloads...)
				h.Reboot = info.Updates.RebootRequired
				h.Security = info.Updates
			}
		}(&v.Hosts[i])
	}
	wg.Wait()
	return v
}

// api is the Updates page's API under /api/updates. ctx lives as long as the
// conductor, for what goes on after the answer.
func (u *updater) api(ctx context.Context, user func(*http.Request) string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/updates", func(w http.ResponseWriter, r *http.Request) {
		httpjson.Write(w, http.StatusOK, u.view(r.Context()))
	})
	mux.HandleFunc("GET /api/updates/summary", func(w http.ResponseWriter, _ *http.Request) {
		httpjson.Write(w, http.StatusOK, u.summary())
	})
	start := func(f func(*http.Request) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if err := f(r); err != nil {
				httpjson.Error(w, http.StatusConflict, err)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		}
	}
	mux.HandleFunc("POST /api/updates/look", start(func(*http.Request) error { return u.look(ctx) }))
	mux.HandleFunc("POST /api/updates/now", start(func(r *http.Request) error { return u.now(ctx, user(r)) }))
	mux.HandleFunc("PUT /api/updates/schedule", func(w http.ResponseWriter, r *http.Request) {
		var s schedule
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&s); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		if err := s.validate(); err != nil {
			httpjson.Error(w, http.StatusUnprocessableEntity, err)
			return
		}
		u.mu.Lock()
		u.state.Schedule, u.state.ScheduleSet = s, time.Now()
		u.save()
		u.mu.Unlock()
		select {
		case u.rescheduled <- struct{}{}:
		default:
		}
		u.log.Info("the schedule for updates changed", "every", s.Every, "at", s.At, "day", s.Day, "user", user(r))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/updates/restarts", func(w http.ResponseWriter, r *http.Request) {
		var s restartSchedule
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&s); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		if err := s.validate(); err != nil {
			httpjson.Error(w, http.StatusUnprocessableEntity, err)
			return
		}
		u.mu.Lock()
		u.state.Restarts = s.startingAfter(time.Now())
		u.save()
		u.mu.Unlock()
		select {
		case u.maint.rescheduled <- struct{}{}:
		default:
		}
		u.log.Info("the maintenance window changed", "every", s.Every, "at", s.At, "day", s.Day, "user", user(r))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/updates/choice", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Ask      *bool `json:"ask"`
			Approved *bool `json:"approved"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		if body.Ask != nil {
			u.state.Ask, u.state.Approved = *body.Ask, false
		}
		if body.Approved != nil {
			u.state.Approved = *body.Approved && u.state.Ask
		}
		u.save()
		u.log.Info("the choice for updates changed", "ask", u.state.Ask, "approved", u.state.Approved, "user", user(r))
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
