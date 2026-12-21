package miljo

import (
	"bytes"
	"context"
	"encoding/base64"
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

// Gren är miljörepots huvudgren. Det som står där är den önskade miljön.
const Gren = "main"

// readme följer med i varje commit så att den som klonar repot vet vad det är.
const readme = `# Miljörepot

Här står företagets önskade miljö i ` + "`foretaget.yaml`" + ` (ADR 0022 i EmergencyCompany).

- Ändringar i dirigentens GUI blir commits här, med administratören som författare.
- Vill du ändra något själv: gör en gren och en pull request. Dirigenten provar
  filen och visar vad som körs om. När pull requesten mergas till main stämmer
  dirigenten av och kör om de steg som påverkas.
- Inga hemligheter står här. De finns i dirigentens valv och nämns bara med namn.
`

// Repo är miljörepot: ett git-repo utan arbetskatalog, där varje commit har
// foretaget.yaml. Commits görs med gits lågnivåkommandon, så inget kan
// ligga kvar halvfärdigt i en arbetskatalog.
type Repo struct {
	Dir string
	mu  sync.Mutex
}

// Forfattare är den som gjort en ändring.
type Forfattare struct {
	Namn  string `json:"namn"`
	Epost string `json:"epost"`
}

// Commit är en version av filen.
type Commit struct {
	Hash       string    `json:"hash"`
	Forfattare string    `json:"forfattare"`
	Epost      string    `json:"epost,omitempty"`
	Tid        time.Time `json:"tid"`
	Rubrik     string    `json:"rubrik"`
	Meddelande string    `json:"meddelande,omitempty"`
	Foraldrar  []string  `json:"foraldrar,omitempty"`
}

// ErrTomt betyder att repot inte har någon commit än.
var ErrTomt = errors.New("the environment repo has no commit yet")

// OpenRepo öppnar repot i dir och skapar det om det saknas.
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
	if _, err := r.git(context.Background(), nil, nil, "init", "--bare", "--quiet", "--initial-branch="+Gren); err != nil {
		return nil, err
	}
	return r, nil
}

// git kör ett git-kommando i repot.
func (r *Repo) git(ctx context.Context, stdin []byte, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + r.Dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Head ger senaste commit på ref (till exempel "main"), eller ErrTomt.
func (r *Repo) Head(ctx context.Context, ref string) (string, error) {
	out, err := r.git(ctx, nil, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", ErrTomt
	}
	return strings.TrimSpace(out), nil
}

// Read ger filen i rev.
func (r *Repo) Read(ctx context.Context, rev string) ([]byte, error) {
	if _, err := r.Head(ctx, rev); err != nil {
		return nil, err
	}
	out, err := r.git(ctx, nil, nil, "cat-file", "blob", rev+":"+Filnamn)
	if err != nil {
		return nil, fmt.Errorf("%s is missing in %s: %w", Filnamn, rev, err)
	}
	return []byte(out), nil
}

// Load läser och validerar filen i rev.
func (r *Repo) Load(ctx context.Context, rev string) (*Foretaget, error) {
	b, err := r.Read(ctx, rev)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Commit skriver content som foretaget.yaml i en ny commit ovanpå parent
// (tom för den första) och flyttar ref dit, om ref fortfarande pekar på
// parent. Det ger den nya commitens hash.
func (r *Repo) Commit(ctx context.Context, ref, parent string, content []byte, who Forfattare, msg string, when time.Time) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.commitLocked(ctx, ref, parent, content, who, msg, when)
}

func (r *Repo) commitLocked(ctx context.Context, ref, parent string, content []byte, who Forfattare, msg string, when time.Time) (string, error) {
	c, err := r.commitObject(ctx, parent, content, who, msg, when)
	if err != nil {
		return "", err
	}
	old := parent
	if old == "" {
		old = strings.Repeat("0", 40)
	}
	if _, err := r.git(ctx, nil, nil, "update-ref", "refs/heads/"+ref, c, old); err != nil {
		return "", fmt.Errorf("%s has changed in the meantime: %w", ref, err)
	}
	return c, nil
}

// SetRef flyttar ref till commit, till exempel en markering av vad som
// senast stämts av.
func (r *Repo) SetRef(ctx context.Context, ref, commit string) error {
	_, err := r.git(ctx, nil, nil, "update-ref", ref, commit)
	return err
}

// Log ger de senaste n commits på rev, nyast först.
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
		cs = append(cs, Commit{Hash: f[0], Forfattare: f[1], Epost: f[2], Tid: time.Unix(ts, 0).UTC(),
			Foraldrar: strings.Fields(f[4]), Rubrik: f[5], Meddelande: strings.TrimSpace(f[6])})
	}
	return cs, nil
}

// Show ger diffen som commit införde i foretaget.yaml.
func (r *Repo) Show(ctx context.Context, commit string) (string, error) {
	if _, err := r.Head(ctx, commit); err != nil {
		return "", err
	}
	return r.git(ctx, nil, nil, "show", "--format=", "--no-color", "--first-parent", commit, "--", Filnamn)
}

// Avstamd är referensen till den version som dirigenten senast stämt av
// mot: det läge som miljön faktiskt har.
const Avstamd = "refs/ec/avstamd"

// ErrKrock betyder att en ändring inte gick att göra ovanpå de ändringar som
// kommit till main sedan, eftersom samma sak (ett fält, en användare, en
// DNS-post) ändrats på båda håll.
var ErrKrock = errors.New("the change clashes with another change in foretaget.yaml")

// CommitOnto gör en commit med content ovanpå base och för in den i ref.
// Har ref flyttats förbi base görs ändringen om ovanpå ref med en
// trevägssammanslagning (Merge), så att historiken blir rak. Krockar den ges
// ErrKrock och ref lämnas orörd.
func (r *Repo) CommitOnto(ctx context.Context, ref, base string, content []byte, who Forfattare, msg string, when time.Time) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	head, err := r.Head(ctx, ref)
	if errors.Is(err, ErrTomt) {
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

// merge för in ändringen från base till content ovanpå head, fält för fält.
func (r *Repo) merge(ctx context.Context, base, head string, content []byte) ([]byte, error) {
	load := func(rev string) (*Foretaget, error) {
		if rev == "" {
			return Ny(), nil
		}
		return r.Load(ctx, rev)
	}
	b, err := load(base)
	if err != nil {
		return nil, err
	}
	h, err := load(head)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKrock, err)
	}
	o, err := Parse(content)
	if err != nil {
		return nil, err
	}
	m, err := Merge(b, o, h)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKrock, err)
	}
	return m.Marshal()
}

// commitObject skapar en commit utan att flytta någon referens.
func (r *Repo) commitObject(ctx context.Context, parent string, content []byte, who Forfattare, msg string, when time.Time) (string, error) {
	blob, err := r.git(ctx, content, nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	rd, err := r.git(ctx, []byte(readme), nil, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	tree, err := r.git(ctx, []byte(fmt.Sprintf("100644 blob %s\tREADME.md\n100644 blob %s\t%s\n",
		strings.TrimSpace(rd), strings.TrimSpace(blob), Filnamn)), nil, "mktree")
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
		"GIT_AUTHOR_NAME=" + who.Namn, "GIT_AUTHOR_EMAIL=" + who.Epost, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=Dirigenten", "GIT_COMMITTER_EMAIL=dirigenten@emergencycompany.invalid", "GIT_COMMITTER_DATE=" + date,
	}
	c, err := r.git(ctx, []byte(msg+"\n"), env, append(args, "-F", "-")...)
	return strings.TrimSpace(c), err
}

// Fjarr är git-servern som repot hålls i takt med (ADR 0022).
type Fjarr struct {
	// URL är repots adress, till exempel https://git.exempel.se/foretaget/miljo.git.
	URL string
	// Anvandare och Losenord är dirigentens konto.
	Anvandare, Losenord string
	// CAFile är företagets CA, som git-serverns certifikat kommer från.
	CAFile string
}

// RemoteMain är referensen till main på git-servern efter Fetch.
const RemoteMain = "refs/remotes/origin/main"

// env ger git inloggningen utan att lösenordet syns bland argumenten.
func (f Fjarr) env() []string {
	auth := base64.StdEncoding.EncodeToString([]byte(f.Anvandare + ":" + f.Losenord))
	e := []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + auth}
	if f.CAFile != "" {
		e = append(e, "GIT_SSL_CAINFO="+f.CAFile)
	}
	return e
}

// Fetch hämtar main och pull requesternas grenar från git-servern.
func (r *Repo) Fetch(ctx context.Context, f Fjarr) error {
	_, err := r.git(ctx, nil, f.env(), "fetch", "--quiet", "--prune", "--no-tags", f.URL,
		"+refs/heads/*:refs/remotes/origin/*")
	return err
}

// Push skickar main till git-servern. Den skriver inte över ändringar där.
func (r *Repo) Push(ctx context.Context, f Fjarr) error {
	head, err := r.Head(ctx, Gren)
	if err != nil {
		return err
	}
	if _, err := r.git(ctx, nil, f.env(), "push", "--quiet", f.URL, head+":refs/heads/"+Gren); err != nil {
		return err
	}
	return r.SetRef(ctx, RemoteMain, head)
}

// IsAncestor är sant när a finns i b:s historik.
func (r *Repo) IsAncestor(ctx context.Context, a, b string) bool {
	_, err := r.git(ctx, nil, nil, "merge-base", "--is-ancestor", a, b)
	return err == nil
}

// RebaseOnto gör om commits som finns i upto men inte i onto ovanpå onto, en
// i taget med trevägssammanslagning (Merge), och ger den nya toppen. En commit som
// krockar hoppas över och står i skipped.
func (r *Repo) RebaseOnto(ctx context.Context, onto, upto string) (head string, skipped []Commit, err error) {
	out, err := r.git(ctx, nil, nil, "rev-list", "--reverse", "--no-merges", upto, "^"+onto)
	if err != nil {
		return "", nil, err
	}
	head = onto
	for _, c := range strings.Fields(out) {
		info, err := r.Log(ctx, c, 1)
		if err != nil || len(info) != 1 {
			return "", nil, fmt.Errorf("read commit %s: %w", c, err)
		}
		parent := ""
		if len(info[0].Foraldrar) > 0 {
			parent = info[0].Foraldrar[0]
		}
		content, err := r.Read(ctx, c)
		if err != nil {
			return "", nil, err
		}
		b, err := r.merge(ctx, parent, head, content)
		if errors.Is(err, ErrKrock) {
			skipped = append(skipped, info[0])
			continue
		} else if err != nil {
			return "", nil, err
		}
		msg := info[0].Rubrik
		if info[0].Meddelande != "" {
			msg += "\n\n" + info[0].Meddelande
		}
		head, err = r.commitObject(ctx, head, []byte(b), Forfattare{Namn: info[0].Forfattare, Epost: info[0].Epost}, msg, info[0].Tid)
		if err != nil {
			return "", nil, err
		}
	}
	return head, skipped, nil
}

// MoveRef flyttar ref från old till new, om den fortfarande pekar på old.
func (r *Repo) MoveRef(ctx context.Context, ref, newHash, old string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.git(ctx, nil, nil, "update-ref", ref, newHash, old)
	return err
}

// Refs ger referenserna under prefix med sina commits, till exempel
// refs/remotes/origin/.
func (r *Repo) Refs(ctx context.Context, prefix string) (map[string]string, error) {
	out, err := r.git(ctx, nil, nil, "for-each-ref", "--format=%(refname) %(objectname)", prefix)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if name, hash, ok := strings.Cut(l, " "); ok {
			refs[name] = hash
		}
	}
	return refs, nil
}

// MergeBase ger den senaste gemensamma commiten för a och b.
func (r *Repo) MergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := r.git(ctx, nil, nil, "merge-base", a, b)
	return strings.TrimSpace(out), err
}
