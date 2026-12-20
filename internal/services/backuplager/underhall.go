package backuplager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// RepoName är förrådets katalog på backupdisken; värdarna skickar till
// rest:https://backup.<domän>/foretag/.
const RepoName = "foretag"

// Behåll på backupdisken (ADR 0014).
const (
	KeepDaily   = 14
	KeepWeekly  = 8
	KeepMonthly = 12
)

// Result är utfallet av rensning, återställningsprov eller molnkopia.
type Result struct {
	Time  time.Time `json:"time,omitzero"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// Cloud är molnkopian (tillval): en S3-hink med Object Lock.
type Cloud struct {
	// Repo är restic-förrådet, till exempel s3:https://s3.eu-north-1.amazonaws.com/hink/foretag.
	Repo string `json:"repo"`
	// Bucket är hinkens namn, för GUI:t.
	Bucket string `json:"bucket"`
	// KeepDays är hur länge molnkopian behåller backuper, standard 90.
	KeepDays int `json:"keepDays,omitempty"`
}

// Underhall kör restic mot förrådet på backupdisken: rensning,
// kontroll och återställningsprov varje vecka, och molnkopia varje natt.
type Underhall struct {
	Restic   string // sökväg till restic
	Repo     string // förrådet på disken
	Password string // fil med förrådets lösenord (återställningsnyckeln)
	Cloud    *Cloud
	// CloudEnv är S3-nycklarna (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY).
	CloudEnv []string
	Tmp      string // katalog för återställningsprovet
	// ProveWorkload är arbetslasten som återställningsprovet läser tillbaka.
	ProveWorkload string
}

func (u *Underhall) restic(ctx context.Context, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, u.Restic, append([]string{"--no-cache", "--json"}, args...)...)
	cmd.Env = append(append(os.Environ(), env...), "RESTIC_PASSWORD_FILE="+u.Password)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.LastIndex(msg, "\n"); i >= 0 {
			msg = msg[i+1:]
		}
		return out.Bytes(), fmt.Errorf("restic %s: %v: %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

// Prune glömmer gamla backuper och tar bort data som ingen backup behöver.
// Grupperna är värd och sökväg, alltså en per arbetslast; taggarna innehåller
// planversionen och duger inte att gruppera på.
func (u *Underhall) Prune(ctx context.Context) error {
	_, err := u.restic(ctx, nil, "-r", u.Repo, "forget", "--prune", "--group-by", "host,paths",
		"--keep-daily", fmt.Sprint(KeepDaily), "--keep-weekly", fmt.Sprint(KeepWeekly), "--keep-monthly", fmt.Sprint(KeepMonthly))
	return err
}

// Check läser och kontrollerar 5 % av datan.
func (u *Underhall) Check(ctx context.Context) error {
	_, err := u.restic(ctx, nil, "-r", u.Repo, "check", "--read-data-subset=5%")
	return err
}

// ProveRestore återställer den senaste backupen av ProveWorkload till en
// tillfällig katalog och kontrollerar att den innehåller filer.
func (u *Underhall) ProveRestore(ctx context.Context) (int, error) {
	dir, err := os.MkdirTemp(u.Tmp, "prov-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if _, err := u.restic(ctx, nil, "-r", u.Repo, "restore", "latest", "--tag", "arbetslast:"+u.ProveWorkload, "--target", dir); err != nil {
		return 0, err
	}
	n := 0
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return err
	})
	if err == nil && n == 0 {
		err = fmt.Errorf("backupen av %s innehöll inga filer", u.ProveWorkload)
	}
	return n, err
}

// CopyToCloud kopierar nya backuper till molnet och rensar där det som är
// äldre än KeepDays. Object Lock gör att låsta objekt inte kan raderas; det
// är meningen, och felet från rensningen räknas inte.
func (u *Underhall) CopyToCloud(ctx context.Context) error {
	if u.Cloud == nil {
		return errors.New("ingen molnkopia inställd")
	}
	env := append([]string{"RESTIC_FROM_PASSWORD_FILE=" + u.Password}, u.CloudEnv...)
	if _, err := u.restic(ctx, env, "-r", u.Cloud.Repo, "cat", "config"); err != nil {
		if _, err := u.restic(ctx, env, "-r", u.Cloud.Repo, "init", "--from-repo", u.Repo, "--copy-chunker-params"); err != nil {
			return err
		}
	}
	if _, err := u.restic(ctx, env, "-r", u.Cloud.Repo, "copy", "--from-repo", u.Repo); err != nil {
		return err
	}
	days := u.Cloud.KeepDays
	if days <= 0 {
		days = 90
	}
	_, _ = u.restic(ctx, env, "-r", u.Cloud.Repo, "forget", "--prune", "--group-by", "host,paths", "--keep-within", fmt.Sprintf("%dd", days))
	return nil
}

// Usage är förrådets storlek och ledigt utrymme på disken.
func Usage(disk string) (size, free int64) {
	var st syscall.Statfs_t
	if syscall.Statfs(disk, &st) == nil {
		free = int64(st.Bavail) * int64(st.Bsize)
	}
	_ = filepath.WalkDir(filepath.Join(disk, RepoName), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				size += fi.Size()
			}
		}
		return nil
	})
	return size, free
}

// nextAt är nästa tidpunkt efter now som ligger klockan hh:mm, på veckodagen
// wd om wd >= 0.
func nextAt(now time.Time, hh, mm int, wd time.Weekday, weekly bool) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
	for !t.After(now) || (weekly && t.Weekday() != wd) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// snapshotCount räknar ögonblicksbilderna i förrådet (för loggen).
func (u *Underhall) snapshotCount(ctx context.Context, repo string, env []string) int {
	out, err := u.restic(ctx, env, "-r", repo, "snapshots")
	if err != nil {
		return -1
	}
	var s []json.RawMessage
	if json.Unmarshal(out, &s) != nil {
		return -1
	}
	return len(s)
}
