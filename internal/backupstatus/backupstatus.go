// Package backupstatus håller dirigentens bild av backupen (ADR 0014):
// senaste backup per arbetslast, vilken backupdisk som sitter i, molnkopian
// och återställningsprovet. Det som socd inte kan räkna ut från enstaka
// loggrader (att en backup saknas, att samma disk suttit i för länge, att en
// backup har ovanligt många ändrade filer) räknas ut här och loggas, så att
// grundreglerna i socd gör larm av det.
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
)

// Gränser för larmen (ADR 0014).
const (
	// MaxAge är hur länge en arbetslast får vara utan lyckad backup. Backupen
	// tas en gång per dygn; två timmar extra ger marginal för en lång körning.
	MaxAge = 26 * time.Hour
	// DiskSwapReminder är när GUI:t påminner om att byta backupdisk.
	DiskSwapReminder = 7 * 24 * time.Hour
	// DiskMaxAge är när socd larmar om att samma disk suttit i för länge.
	DiskMaxAge = 14 * 24 * time.Hour
	// History är hur länge antalet ändrade filer sparas för jämförelsen.
	History = 7 * 24 * time.Hour
	// UnusualFactor och UnusualMin: en backup med fler ändrade filer än
	// UnusualFactor gånger medianen för den senaste veckan, och minst
	// UnusualMin, är ovanlig.
	UnusualFactor = 5
	UnusualMin    = 1000
	// minHistory är hur många tidigare backuper som krävs för en jämförelse.
	minHistory = 3
)

// Backup är resultatet av en backup av en arbetslast, som värdagenten
// rapporterar det (`backup klar` / `backup misslyckades`).
type Backup struct {
	Host     string    `json:"host"`
	Workload string    `json:"workload"`
	Time     time.Time `json:"time"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Files    int64     `json:"files"` // ändrade filer (filer_andrade)
	Bytes    int64     `json:"bytes"` // tillagda byte
	Snapshot string    `json:"snapshot,omitempty"`
}

// Workload är läget för en arbetslast.
type Workload struct {
	Host        string    `json:"host"`
	Workload    string    `json:"workload"`
	LastOK      time.Time `json:"lastOk,omitzero"`
	LastFiles   int64     `json:"lastFiles"`
	LastBytes   int64     `json:"lastBytes"`
	LastFailure time.Time `json:"lastFailure,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
	// Since är när arbetslasten började ingå i backupen. En arbetslast som
	// aldrig haft en lyckad backup räknas som sen MaxAge efter Since.
	Since time.Time `json:"since"`
	// Overdue och Unusual räknas ut vid läsning.
	Overdue bool `json:"overdue"`
	Unusual bool `json:"unusual"`
	// history är antalet ändrade filer i lyckade backuper senaste veckan.
	History []Sample `json:"history,omitempty"`
}

// Sample är antalet ändrade filer i en lyckad backup.
type Sample struct {
	Time  time.Time `json:"t"`
	Files int64     `json:"n"`
}

// Disk är backupdisken som sitter i backupvärden.
type Disk struct {
	Label    string    `json:"label,omitempty"` // EC-BACKUP-<n>, tom om ingen disk sitter i
	Inserted time.Time `json:"inserted,omitzero"`
	Removed  time.Time `json:"removed,omitzero"` // när den senaste disken togs ur
	Size     int64     `json:"size,omitempty"`   // förrådets storlek i byte
	Free     int64     `json:"free,omitempty"`   // ledigt på disken i byte
	Updated  time.Time `json:"updated,omitzero"`
}

// Result är utfallet av en molnkopia eller ett återställningsprov.
type Result struct {
	Time  time.Time `json:"time,omitzero"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// State är hela läget, som GUI:t visar det.
type State struct {
	Enabled bool `json:"enabled"` // backupen är driftsatt
	// Schedule är när backupen körs varje natt, till exempel "01:00".
	Schedule  string      `json:"schedule,omitempty"`
	Workloads []*Workload `json:"workloads"`
	Disk      Disk        `json:"disk"`
	// SwapDue är sant när disken suttit i DiskSwapReminder eller längre.
	SwapDue bool `json:"swapDue"`
	// DiskOverdue är sant när disken suttit i DiskMaxAge eller längre.
	DiskOverdue bool    `json:"diskOverdue"`
	Cloud       *Cloud  `json:"cloud,omitempty"`
	RestoreTest *Result `json:"restoreTest,omitempty"`
}

// Cloud är molnkopian (tillval).
type Cloud struct {
	Bucket string `json:"bucket"`
	Last   Result `json:"last"`
}

// Store håller läget och sparar det i en fil.
type Store struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	mu sync.Mutex
	s  State
	// reported håller reda på vad som redan loggats, så att samma sak inte
	// loggas varje timme (socd har dessutom egen tystnad).
	reported map[string]time.Time
}

// Open läser läget från stateDir/backup.json. log får loggraderna som socd
// larmar på.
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
	return st, nil
}

// Enable slår på övervakningen med de arbetslaster som ska ingå, per värd.
// Arbetslaster som inte finns med tas bort; nya räknas från nu. schedule
// gäller bara om inget klockslag valts tidigare (SetSchedule).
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

// ParseSchedule kontrollerar ett klockslag som "1:30" eller "01:30" och ger
// det som "01:30". Backupvärden rensar och provar förrådet söndagar 03.00,
// så backupen får inte starta mellan 02.00 och 03.59.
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

// SetSchedule byter klockslaget för den nattliga backupen.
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

// SetCloud anger molnhinken, eller tar bort molnkopian med en tom sträng.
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

// RecordBackup tar emot resultatet av en backup. En lyckad backup med
// ovanligt många ändrade filer loggas direkt.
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

// DiskInserted anger att disken label sitter i backupvärden. Samma disk igen
// ändrar inte när den sattes i.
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

// DiskRemoved anger att ingen backupdisk sitter i.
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

// DiskUsage anger förrådets storlek och ledigt utrymme på disken som sitter i.
func (st *Store) DiskUsage(size, free int64) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.s.Disk.Size, st.s.Disk.Free, st.s.Disk.Updated = size, free, st.now()
	return st.saveLocked()
}

// RecordCloud tar emot utfallet av en molnkopia.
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

// RecordRestoreTest tar emot utfallet av det veckovisa återställningsprovet.
func (st *Store) RecordRestoreTest(r Result) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if r.Time.IsZero() {
		r.Time = st.now()
	}
	st.s.RestoreTest = &r
	return st.saveLocked()
}

// Get ger en kopia av läget med de uträknade fälten ifyllda.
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

// Check loggar det som socd ska larma om: arbetslaster utan lyckad backup på
// MaxAge och en backupdisk som suttit i DiskMaxAge. Samma sak loggas högst en
// gång per dygn.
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

// Watch kör Check en gång i timmen tills ctx avslutas.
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

// prune tar bort prov äldre än History räknat från now.
func prune(h []Sample, now time.Time) []Sample {
	i := 0
	for i < len(h) && now.Sub(h[i].Time) > History {
		i++
	}
	return slices.Clone(h[i:])
}

// unusual säger om files ändrade filer är ovanligt många jämfört med den
// senaste veckans backuper, och vad som är normalt (medianen).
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
