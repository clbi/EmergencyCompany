package company

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Branch is the environment repo's main branch. What is there is the desired environment.
const Branch = "main"

// readme comes along in every commit so that whoever clones the repo knows what it is.
const readme = `# The environment repo

This is the company's desired environment in ` + "`company.yaml`" + ` (ADR 0022 in EmergencyCompany).

- Changes in the conductor's GUI become commits here, with the administrator as author.
- If you want to change something yourself: push a branch. It becomes a change proposal on the
  conductor's Environment page, with a check of the file and what runs again. When the
  proposal is merged the conductor reconciles and reruns the steps that are affected.
- No secrets are here. They are in the conductor's vault and are only mentioned by name.
`

// Repo is the environment repo: a git repo without a working directory, where every commit has
// company.yaml. Commits are made with git's low-level commands, so nothing can
// be left half-finished in a working directory.
type Repo struct {
	Dir string
	mu  sync.Mutex
}

// Author is the one who made a change.
type Author struct {
	Name  string `json:"namn"`
	Email string `json:"epost"`
}

// Commit is a version of the file.
type Commit struct {
	Hash    string    `json:"hash"`
	Author  string    `json:"forfattare"`
	Email   string    `json:"epost,omitempty"`
	Time    time.Time `json:"tid"`
	Subject string    `json:"rubrik"`
	Message string    `json:"meddelande,omitempty"`
	Parents []string  `json:"foraldrar,omitempty"`
}

// ErrEmpty means that the repo has no commit yet.
var ErrEmpty = errors.New("the environment repo has no commit yet")

// OpenRepo opens the repo in dir and creates it if it is missing.
func OpenRepo(dir string) (*Repo, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, fmt.Errorf("git is missing: %w", err)
	}
	r := &Repo{Dir: dir}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err == nil {
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if _, err := r.git(context.Background(), nil, nil, "init", "--bare", "--quiet", "--initial-branch="+Branch); err != nil {
		return nil, err
	}
	return r, nil
}

// git runs a git command in the repo.
func (r *Repo) git(ctx context.Context, stdin []byte, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + r.Dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	// git's helper for https outlives git and keeps the output open.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Head gives the latest commit on ref (for example "main"), or ErrTomt.
func (r *Repo) Head(ctx context.Context, ref string) (string, error) {
	out, err := r.git(ctx, nil, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", ErrEmpty
	}
	return strings.TrimSpace(out), nil
}

// Read gives the file in rev.
func (r *Repo) Read(ctx context.Context, rev string) ([]byte, error) {
	if _, err := r.Head(ctx, rev); err != nil {
		return nil, err
	}
	out, err := r.git(ctx, nil, nil, "cat-file", "blob", rev+":"+FileName)
	if err != nil {
		// Commits from before the format got English keys have the old name.
		var oerr error
		if out, oerr = r.git(ctx, nil, nil, "cat-file", "blob", rev+":"+OldFileName); oerr != nil {
			return nil, fmt.Errorf("%s is missing in %s: %w", FileName, rev, err)
		}
	}
	return []byte(out), nil
}

// Load reads and validates the file in rev.
func (r *Repo) Load(ctx context.Context, rev string) (*Description, error) {
	b, err := r.Read(ctx, rev)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Commit writes content as company.yaml in a new commit on top of parent
// (empty for the first) and moves ref there, if ref still points to
// parent. It gives the new commit's hash.
func (r *Repo) Commit(ctx context.Context, ref, parent string, content []byte, who Author, msg string, when time.Time) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.commitLocked(ctx, ref, parent, content, who, msg, when)
}

func (r *Repo) commitLocked(ctx context.Context, ref, parent string, content []byte, who Author, msg string, when time.Time) (string, error) {
	c, err := r.commitObject(ctx, parent, content, who, msg, when)
	if err != nil {
		return "", err
	}
	old := parent
	if old == "" {
		old = zeroID
	}
	if _, err := r.git(ctx, nil, nil, "update-ref", "refs/heads/"+ref, c, old); err != nil {
		return "", fmt.Errorf("%s has changed in the meantime: %w", ref, err)
	}
	return c, nil
}

// SetRef moves ref to commit, for example a marker of what was
// last reconciled.
func (r *Repo) SetRef(ctx context.Context, ref, commit string) error {
	_, err := r.git(ctx, nil, nil, "update-ref", ref, commit)
	return err
}

// Log gives the latest n commits on rev, newest first.
func (r *Repo) Log(ctx context.Context, rev string, n int) ([]Commit, error) {
	if _, err := r.Head(ctx, rev); err != nil {
		return nil, nil
	}
	const sep = "\x1e"
	out, err := r.git(ctx, nil, nil, "log", "-n", strconv.Itoa(n), "--format=%H%x1f%an%x1f%ae%x1f%at%x1f%P%x1f%s%x1f%b"+sep, rev)
	if err != nil {
		return nil, err
	}
	var cs []Commit
	for _, rec := range strings.Split(out, sep) {
		rec = strings.TrimLeft(rec, "\n")
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, "\x1f", 7)
		if len(f) < 7 {
			continue
		}
		ts, _ := strconv.ParseInt(f[3], 10, 64)
		cs = append(cs, Commit{Hash: f[0], Author: f[1], Email: f[2], Time: time.Unix(ts, 0).UTC(),
			Parents: strings.Fields(f[4]), Subject: f[5], Message: strings.TrimSpace(f[6])})
	}
	return cs, nil
}

// Show gives the diff that commit introduced in company.yaml.
func (r *Repo) Show(ctx context.Context, commit string) (string, error) {
	if _, err := r.Head(ctx, commit); err != nil {
		return "", err
	}
	return r.git(ctx, nil, nil, "show", "--format=", "--no-color", "--first-parent", commit, "--", FileName, OldFileName)
}

// Reconciled is the reference to the version that the conductor last reconciled
// against: the state the environment actually has.
const Reconciled = "refs/ec/avstamd"

// Exported is the reference to the state the conductor last wrote while main had
// changes that were not reconciled. It descends from Reconciled and is
// not part of main; once main is reconciled it is no longer used.
const Exported = "refs/ec/exported"

// SetExported records content as the state the conductor wrote on top of base.
func (r *Repo) SetExported(ctx context.Context, base string, content []byte, when time.Time) error {
	c, err := r.commitObject(ctx, base, content, Author{Name: "Conductor", Email: "dirigenten@emergencycompany.invalid"},
		"The conductor's state", when)
	if err != nil {
		return err
	}
	return r.SetRef(ctx, Exported, c)
}

// ErrConflict means that a change could not be made on top of the changes that
// have come to main since, because the same item (a field, a user, a
// DNS record) has been changed on both sides.
var ErrConflict = errors.New("the change clashes with another change in company.yaml")

// CommitOnto makes a commit with content on top of base and brings it into ref.
// If ref has moved past base the change is redone on top of ref with a
// three-way merge (Merge), so that the history stays linear. If it collides,
// ErrKrock is given and ref is left untouched.
func (r *Repo) CommitOnto(ctx context.Context, ref, base string, content []byte, who Author, msg string, when time.Time) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	head, err := r.Head(ctx, ref)
	if errors.Is(err, ErrEmpty) {
		head = ""
	} else if err != nil {
		return "", err
	}
	if base == head {
		return r.commitLocked(ctx, ref, head, content, who, msg, when)
	}
	merged, err := r.merge(ctx, base, head, content)
	if err != nil {
		return "", err
	}
	return r.commitLocked(ctx, ref, head, merged, who, msg, when)
}

// merge brings the change from base to content on top of head, field by field.
func (r *Repo) merge(ctx context.Context, base, head string, content []byte) ([]byte, error) {
	load := func(rev string) (*Description, error) {
		if rev == "" {
			return New(), nil
		}
		return r.Load(ctx, rev)
	}
	b, err := load(base)
	if err != nil {
		return nil, err
	}
	h, err := load(head)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	o, err := Parse(content)
	if err != nil {
		return nil, err
	}
	m, err := Merge(b, o, h)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return m.Marshal()
}

// commitObject creates a commit without moving any reference.
func (r *Repo) commitObject(ctx context.Context, parent string, content []byte, who Author, msg string, when time.Time) (string, error) {
	blob, err := r.git(ctx, content, nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	rd, err := r.git(ctx, []byte(readme), nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	tree, err := r.git(ctx, []byte(fmt.Sprintf("100644 blob %s\tREADME.md\n100644 blob %s\t%s\n",
		strings.TrimSpace(rd), strings.TrimSpace(blob), FileName)), nil, "mktree")
	if err != nil {
		return "", err
	}
	args := []string{"commit-tree", strings.TrimSpace(tree)}
	if parent != "" {
		args = append(args, "-p", parent)
	}
	if when.IsZero() {
		when = time.Now()
	}
	date := "@" + strconv.FormatInt(when.Unix(), 10) + " +0000"
	env := []string{
		"GIT_AUTHOR_NAME=" + who.Name, "GIT_AUTHOR_EMAIL=" + who.Email, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=Conductor", "GIT_COMMITTER_EMAIL=dirigenten@emergencycompany.invalid", "GIT_COMMITTER_DATE=" + date,
	}
	c, err := r.git(ctx, []byte(msg+"\n"), env, append(args, "-F", "-")...)
	return strings.TrimSpace(c), err
}

// IsAncestor is true when a is in b's history.
func (r *Repo) IsAncestor(ctx context.Context, a, b string) bool {
	_, err := r.git(ctx, nil, nil, "merge-base", "--is-ancestor", a, b)
	return err == nil
}

// DiffFile gives how company.yaml differs between two commits, as text.
func (r *Repo) DiffFile(ctx context.Context, a, b string) (string, error) {
	return r.git(ctx, nil, nil, "diff", "--no-color", "--no-ext-diff", a, b, "--", FileName, OldFileName)
}

// OtherFiles are the files besides company.yaml that differ between two commits.
func (r *Repo) OtherFiles(ctx context.Context, a, b string) ([]string, error) {
	out, err := r.git(ctx, nil, nil, "diff", "--name-only", "-z", a, b, "--", ".", ":(exclude)"+FileName, ":(exclude)"+OldFileName)
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(out, func(c rune) bool { return c == 0 }), nil
}

// Size is how large the file is in rev, so that a file from outside can be
// refused before it is read.
func (r *Repo) Size(ctx context.Context, rev string) (int64, error) {
	for _, n := range []string{FileName, OldFileName} {
		if out, err := r.git(ctx, nil, nil, "cat-file", "-s", rev+":"+n); err == nil {
			return strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		}
	}
	return 0, fmt.Errorf("%s is missing", FileName)
}

// Branch makes a branch with one commit, with content as company.yaml, on top
// of base. There must not be a branch with that name.
func (r *Repo) Branch(ctx context.Context, name, base string, content []byte, who Author, msg string, when time.Time) (string, error) {
	c, err := r.commitObject(ctx, base, content, who, msg, when)
	if err != nil {
		return "", err
	}
	return c, r.MoveRef(ctx, "refs/heads/"+name, c, zeroID)
}

// zeroID stands for a reference that does not exist.
var zeroID = strings.Repeat("0", 40)

// RemoveRef removes ref, if it still points to old.
func (r *Repo) RemoveRef(ctx context.Context, ref, old string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.git(ctx, nil, nil, "update-ref", "-d", ref, old)
	return err
}

// MoveRef moves ref from old to new, if it still points to old.
func (r *Repo) MoveRef(ctx context.Context, ref, newHash, old string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.git(ctx, nil, nil, "update-ref", ref, newHash, old)
	return err
}

// MergeBase gives the latest common commit for a and b.
func (r *Repo) MergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := r.git(ctx, nil, nil, "merge-base", a, b)
	return strings.TrimSpace(out), err
}
