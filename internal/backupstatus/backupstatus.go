// Package backupstatus keeps the conductor's picture of the backup (ADR 0014):
// the latest backup per workload, which backup disk is inserted, the cloud copy
// and the restore test. What socd cannot work out from single
// log lines (that a backup is missing, that the same disk has been in too long, that a
// backup has unusually many changed files) is worked out here and logged, so that
// the base rules in socd make alerts of it.
package backupstatus

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/oldnames"
)

// Limits for the alerts (ADR 0014).
const (
	// MaxAge is how long a workload may be without a successful backup. The backup
	// is taken once a day; two extra hours give margin for a long run.
	MaxAge = 26 * time.Hour
	// DiskSwapReminder is when the GUI reminds to swap the backup disk.
	DiskSwapReminder = 7 * 24 * time.Hour
	// DiskMaxAge is when socd alerts that the same disk has been in too long.
	DiskMaxAge = 14 * 24 * time.Hour
	// History is how long the number of changed files is kept for the comparison.
	History = 7 * 24 * time.Hour
	// UnusualFactor and UnusualMin: a backup with more changed files than
	// UnusualFactor times the median for the last week, and at least
	// UnusualMin, is unusual.
	UnusualFactor = 5
	UnusualMin    = 1000
	// minHistory is how many earlier backups are required for a comparison.
	minHistory = 3
)

// Backup is the result of a backup of a workload, as the host agent
// reports it (`backup done` / `backup failed`).
type Backup struct {
	Host     string    `json:"host"`
	Workload string    `json:"workload"`
	Time     time.Time `json:"time"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Files    int64     `json:"files"` // changed files (files_changed)
	Bytes    int64     `json:"bytes"` // tillagda byte
	Snapshot string    `json:"snapshot,omitempty"`
}

// Workload is the state of a workload.
type Workload struct {
	Host        string    `json:"host"`
	Workload    string    `json:"workload"`
	LastOK      time.Time `json:"lastOk,omitzero"`
	LastFiles   int64     `json:"lastFiles"`
	LastBytes   int64     `json:"lastBytes"`
	LastFailure time.Time `json:"lastFailure,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
	// Since is when the workload started being part of the backup. A workload that
	// has never had a successful backup counts as late MaxAge after Since.
	Since time.Time `json:"since"`
	// Overdue and Unusual are worked out when read.
	Overdue bool `json:"overdue"`
	Unusual bool `json:"unusual"`
	// history is the number of changed files in successful backups the last week.
	History []Sample `json:"history,omitempty"`
}

// Sample is the number of changed files in a successful backup.
type Sample struct {
	Time  time.Time `json:"t"`
	Files int64     `json:"n"`
}

// Disk is the backup disk inserted in the backup host.
type Disk struct {
	Label    string    `json:"label,omitempty"` // EC-BACKUP-<n>, empty if no disk is inserted
	Inserted time.Time `json:"inserted,omitzero"`
	Removed  time.Time `json:"removed,omitzero"` // when the latest disk was removed
	Size     int64     `json:"size,omitempty"`   // the repository's size in bytes
	Free     int64     `json:"free,omitempty"`   // free on the disk in bytes
	Updated  time.Time `json:"updated,omitzero"`
}

// Result is the outcome of a cloud copy or a restore test.
type Result struct {
	Time  time.Time `json:"time,omitzero"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// State is the whole state, as the GUI shows it.
type State struct {
	Enabled bool `json:"enabled"` // the backup is deployed
	// Schedule is when the backup runs every night, for example "01:00".
	Schedule  string      `json:"schedule,omitempty"`
	Workloads []*Workload `json:"workloads"`
	Disk      Disk        `json:"disk"`
	// SwapDue is true when the disk has been in DiskSwapReminder or longer.
	SwapDue bool `json:"swapDue"`
	// DiskOverdue is true when the disk has been in DiskMaxAge or longer.
	DiskOverdue bool    `json:"diskOverdue"`
	Cloud       *Cloud  `json:"cloud,omitempty"`
	RestoreTest *Result `json:"restoreTest,omitempty"`
}

// Cloud is the cloud copy (optional).
type Cloud struct {
	Bucket string `json:"bucket"`
	Last   Result `json:"last"`
}

// Store keeps the state and saves it in a file.
type Store struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	mu sync.Mutex
	s  State
	// reported keeps track of what has already been logged, so that the same thing is not
	// logged every hour (socd also has its own silencing).
	reported map[string]time.Time
}

// Open reads the state from stateDir/backup.json. log gets the log lines that socd
// alerts on.
func Open(stateDir string, log *slog.Logger) (*Store, error) {
	st := &Store{path: filepath.Join(stateDir, "backup.json"), log: log, now: time.Now, reported: map[string]time.Time{}}
	if st.log == nil {
		st.log = slog.New(slog.DiscardHandler)
	}
	b, err := os.ReadFile(st.path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &st.s); err != nil {
		return nil, err
	}
	// Saved before the services got English names (ADR 0053). The next backup
	// reads the data from a new directory and counts every file as changed, so
	// what is normal has to be learned again.
	for _, w := range st.s.Workloads {
		if n := oldnames.Workload(w.Workload); n != w.Workload {
			w.Workload, w.History = n, nil
		}
	}
	return st, nil
}

// Enable turns on the monitoring with the workloads to include, per host.
// Workloads that are not included are removed; new ones count from now. schedule
// only applies if no time has been chosen earlier (SetSchedule).
func (st *Store) Enable(schedule string, workloads map[string][]string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	st.s.Enabled = true
	if st.s.Schedule == "" {
		st.s.Schedule = schedule
	}
	var keep []*Workload
	for host, names := range workloads {
		for _, n := range names {
			w := st.find(host, n)
			if w == nil {
				w = &Workload{Host: host, Workload: n, Since: now}
			}
			keep = append(keep, w)
		}
	}
	sort.Slice(keep, func(i, j int) bool {
		if keep[i].Host != keep[j].Host {
			return keep[i].Host < keep[j].Host
		}
		return keep[i].Workload < keep[j].Workload
	})
	st.s.Workloads = keep
	return st.saveLocked()
}

// ParseSchedule checks a time like "1:30" or "01:30" and gives
// it as "01:30". The backup host prunes and tests the repository on Sundays 03.00,
// so the backup may not start between 02.00 and 03.59.
func ParseSchedule(v string) (string, error) {
	t, err := time.Parse("15:04", strings.ReplaceAll(strings.TrimSpace(v), ".", ":"))
	if err != nil {
		return "", errors.New("enter the time as hh:mm, for example 01:00")
	}
	if h := t.Hour(); h == 2 || h == 3 {
		return "", errors.New("choose a time outside 02:00–03:59; then the backup host prunes and checks the repository")
	}
	return t.Format("15:04"), nil
}

// SetSchedule changes the time for the nightly backup.
func (st *Store) SetSchedule(v string) error {
	at, err := ParseSchedule(v)
	if err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.Schedule = at
	return st.saveLocked()
}

// SetCloud sets the cloud bucket, or removes the cloud copy with an empty string.
func (st *Store) SetCloud(bucket string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if bucket == "" {
		st.s.Cloud = nil
	} else if st.s.Cloud == nil {
		st.s.Cloud = &Cloud{Bucket: bucket}
	} else {
		st.s.Cloud.Bucket = bucket
	}
	return st.saveLocked()
}

func (st *Store) find(host, workload string) *Workload {
	for _, w := range st.s.Workloads {
		if w.Host == host && w.Workload == workload {
			return w
		}
	}
	return nil
}

// RecordBackup receives the result of a backup. A successful backup with
// unusually many changed files is logged at once.
func (st *Store) RecordBackup(b Backup) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if b.Time.IsZero() {
		b.Time = st.now()
	}
	w := st.find(b.Host, b.Workload)
	if w == nil {
		w = &Workload{Host: b.Host, Workload: b.Workload, Since: b.Time}
		st.s.Workloads = append(st.s.Workloads, w)
	}
	if !b.OK {
		w.LastFailure, w.LastError = b.Time, b.Error
		return st.saveLocked()
	}
	if normal, ok := unusual(w.History, b.Files, b.Time); ok {
		st.log.Error("unusually many changed files in backup", "host", b.Host, "workload", b.Workload,
			"files_changed", b.Files, "normal", normal)
	}
	w.LastOK, w.LastFiles, w.LastBytes = b.Time, b.Files, b.Bytes
	w.History = append(prune(w.History, b.Time), Sample{Time: b.Time, Files: b.Files})
	return st.saveLocked()
}

// DiskInserted says that the disk label is inserted in the backup host. The same disk again
// does not change when it was inserted.
func (st *Store) DiskInserted(label string, at time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if at.IsZero() {
		at = st.now()
	}
	if st.s.Disk.Label != label {
		st.s.Disk = Disk{Label: label, Inserted: at, Removed: st.s.Disk.Removed}
		delete(st.reported, "disk")
	}
	st.s.Disk.Updated = at
	return st.saveLocked()
}

// DiskRemoved says that no backup disk is inserted.
func (st *Store) DiskRemoved(at time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if at.IsZero() {
		at = st.now()
	}
	if st.s.Disk.Label != "" {
		st.s.Disk = Disk{Removed: at}
	}
	st.s.Disk.Updated = at
	return st.saveLocked()
}

// DiskUsage sets the repository's size and the free space on the inserted disk.
func (st *Store) DiskUsage(size, free int64) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.Disk.Size, st.s.Disk.Free, st.s.Disk.Updated = size, free, st.now()
	return st.saveLocked()
}

// RecordCloud receives the outcome of a cloud copy.
func (st *Store) RecordCloud(r Result) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if r.Time.IsZero() {
		r.Time = st.now()
	}
	if st.s.Cloud == nil {
		st.s.Cloud = &Cloud{}
	}
	st.s.Cloud.Last = r
	return st.saveLocked()
}

// RecordRestoreTest receives the outcome of the weekly restore test.
func (st *Store) RecordRestoreTest(r Result) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if r.Time.IsZero() {
		r.Time = st.now()
	}
	st.s.RestoreTest = &r
	return st.saveLocked()
}

// Get gives a copy of the state with the worked-out fields filled in.
func (st *Store) Get() State {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.viewLocked(st.now())
}

func (st *Store) viewLocked(now time.Time) State {
	s := st.s
	s.Workloads = make([]*Workload, 0, len(st.s.Workloads))
	for _, w := range st.s.Workloads {
		c := *w
		c.History = slices.Clone(w.History)
		c.Overdue = s.Enabled && overdue(&c, now)
		if len(c.History) > 0 {
			last := c.History[len(c.History)-1]
			_, c.Unusual = unusual(c.History[:len(c.History)-1], last.Files, last.Time)
		}
		s.Workloads = append(s.Workloads, &c)
	}
	if s.Disk.Label != "" && !s.Disk.Inserted.IsZero() {
		in := now.Sub(s.Disk.Inserted)
		s.SwapDue, s.DiskOverdue = in >= DiskSwapReminder, in >= DiskMaxAge
	}
	if st.s.Cloud != nil {
		c := *st.s.Cloud
		s.Cloud = &c
	}
	if st.s.RestoreTest != nil {
		r := *st.s.RestoreTest
		s.RestoreTest = &r
	}
	return s
}

func overdue(w *Workload, now time.Time) bool {
	last := w.LastOK
	if last.IsZero() {
		last = w.Since
	}
	return now.Sub(last) > MaxAge
}

// Check logs what socd should alert on: workloads without a successful backup in
// MaxAge and a backup disk that has been in for DiskMaxAge. The same thing is logged at most
// once a day.
func (st *Store) Check() {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	s := st.viewLocked(now)
	if !s.Enabled {
		return
	}
	once := func(key string) bool {
		if t, ok := st.reported[key]; ok && now.Sub(t) < 24*time.Hour {
			return false
		}
		st.reported[key] = now
		return true
	}
	for _, w := range s.Workloads {
		if !w.Overdue {
			delete(st.reported, "backup/"+w.Host+"/"+w.Workload)
			continue
		}
		if !once("backup/" + w.Host + "/" + w.Workload) {
			continue
		}
		args := []any{"host", w.Host, "workload", w.Workload}
		if w.LastOK.IsZero() {
			args = append(args, "last", "never")
		} else {
			args = append(args, "last", w.LastOK.UTC().Format(time.RFC3339), "hours", int(now.Sub(w.LastOK).Hours()))
		}
		if w.LastError != "" && w.LastFailure.After(w.LastOK) {
			args = append(args, "error", w.LastError)
		}
		st.log.Error("no successful backup", args...)
	}
	if s.DiskOverdue && once("disk") {
		st.log.Warn("the same backup disk has been in for a long time", "disk", s.Disk.Label,
			"days", int(now.Sub(s.Disk.Inserted).Hours()/24))
	}
}

// Watch runs Check once an hour until ctx ends.
func (st *Store) Watch(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		st.Check()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (st *Store) saveLocked() error {
	b, err := json.MarshalIndent(st.s, "", "  ")
	if err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}

// prune removes samples older than History counted from now.
func prune(h []Sample, now time.Time) []Sample {
	i := 0
	for i < len(h) && now.Sub(h[i].Time) > History {
		i++
	}
	return slices.Clone(h[i:])
}

// unusual says whether files changed files are unusually many compared with the
// last week's backups, and what is normal (the median).
func unusual(h []Sample, files int64, now time.Time) (int64, bool) {
	h = prune(h, now)
	if len(h) < minHistory {
		return 0, false
	}
	n := make([]int64, len(h))
	for i, s := range h {
		n[i] = s.Files
	}
	slices.Sort(n)
	median := n[len(n)/2]
	if len(n)%2 == 0 {
		median = (n[len(n)/2-1] + n[len(n)/2]) / 2
	}
	return median, files >= UnusualMin && files > UnusualFactor*median
}
