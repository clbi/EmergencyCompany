package backupstore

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

// RepoName is the repository's directory on the backup disk; the hosts send to
// rest:https://backup.<domain>/foretag/.
const RepoName = "foretag"

// Keep on the backup disk (ADR 0014).
const (
	KeepDaily   = 14
	KeepWeekly  = 8
	KeepMonthly = 12
)

// Result is the outcome of pruning, restore test or cloud copy.
type Result struct {
	Time  time.Time `json:"time,omitzero"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
}

// Cloud is the cloud copy (optional): an S3 bucket with Object Lock.
type Cloud struct {
	// Repo is the restic repository, for example s3:https://s3.eu-north-1.amazonaws.com/bucket/foretag.
	Repo string `json:"repo"`
	// Bucket is the bucket's name, for the GUI.
	Bucket string `json:"bucket"`
	// KeepDays is how long the cloud copy keeps backups, default 90.
	KeepDays int `json:"keepDays,omitempty"`
}

// Maintenance runs restic against the repository on the backup disk: pruning,
// check and restore test every week, and cloud copy every night.
type Maintenance struct {
	Restic   string // path to restic
	Repo     string // the repository on the disk
	Password string // file with the repository's password (the recovery key)
	Cloud    *Cloud
	// CloudEnv are the S3 keys (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY).
	CloudEnv []string
	Tmp      string // directory for the restore test
	// ProveWorkload is the workload the restore test reads back.
	ProveWorkload string
}

func (u *Maintenance) restic(ctx context.Context, env []string, args ...string) ([]byte, error) {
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

// Prune forgets old backups and removes data that no backup needs.
// The groups are host and path, that is one per workload; the tags contain
// the plan version and are not suitable for grouping.
func (u *Maintenance) Prune(ctx context.Context) error {
	_, err := u.restic(ctx, nil, "-r", u.Repo, "forget", "--prune", "--group-by", "host,paths",
		"--keep-daily", fmt.Sprint(KeepDaily), "--keep-weekly", fmt.Sprint(KeepWeekly), "--keep-monthly", fmt.Sprint(KeepMonthly))
	return err
}

// Check reads and checks 5 % of the data.
func (u *Maintenance) Check(ctx context.Context) error {
	_, err := u.restic(ctx, nil, "-r", u.Repo, "check", "--read-data-subset=5%")
	return err
}

// ProveRestore restores the latest backup of ProveWorkload to a
// temporary directory and checks that it contains files.
func (u *Maintenance) ProveRestore(ctx context.Context) (int, error) {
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
		err = fmt.Errorf("the backup of %s contained no files", u.ProveWorkload)
	}
	return n, err
}

// CopyToCloud copies new backups to the cloud and prunes there what is
// older than KeepDays. Object Lock means that locked objects cannot be deleted; that
// is intended, and the error from the pruning is not counted.
func (u *Maintenance) CopyToCloud(ctx context.Context) error {
	if u.Cloud == nil {
		return errors.New("no cloud copy set up")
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

// Usage is the repository's size and the free space on the disk.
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

// nextAt is the next time after now that is at hh:mm, on the weekday
// wd if wd >= 0.
func nextAt(now time.Time, hh, mm int, wd time.Weekday, weekly bool) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
	for !t.After(now) || (weekly && t.Weekday() != wd) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// snapshotCount counts the snapshots in the repository (for the log).
func (u *Maintenance) snapshotCount(ctx context.Context, repo string, env []string) int {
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
