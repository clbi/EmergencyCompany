package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostbackup"
	"github.com/clbi/emergencycompany/internal/oldnames"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/backupstore"
)

// Restore the whole company from a backup disk when the conductor is
// installed (ADR 0014). The technician inserts the backup disk in the
// conductor and chooses "Restore from backup" in the plan's first question.
// The conductor reads back its own state, restarts and runs the plan as
// usual, but every service with data gets its /data restored before it starts.

const (
	restoreStateFile = "aterstallning.json"
	startBlank       = "Start from a blank slate"
	startRestore     = "Restore from backup"
	startFromDisk    = "The backup disk"
	startFromCloud   = "The cloud copy in the S3 bucket"
	// cloudCopyDir is where the cloud copy is fetched in the conductor's state.
	cloudCopyDir = "molnkopia"
	// restorePort is where the conductor serves the backup disk to the hosts
	// while the company is restored.
	restorePort = "7445"
	// restoreWindow is how long after the conductor's backup a service's backup
	// may have been taken to belong to the same night.
	restoreWindow = 12 * time.Hour
)

// restoreFiles is what in the conductor's state is read back. The hosts
// (hosts.json) are paired again, and the plan's state is rebuilt with the answers.
var restoreFiles = []string{"hemligheter.json", companyCAFile, "katalog.json", "m365.json", "exportpaket.json", "documents", intakeFile, getGoingFile,
	"oidc.json", "backup.json", backupStoreFile, backupDisksFile, "pki", envDir, proposalsFile, gitKeysFile}

// restoreState is an ongoing restore.
// restoreDiskDir is where the backup disk shows up in the conductor (the same
// udev rule as on the hosts). Replaced in the tests.
var restoreDiskDir = backupDiskHostDir

type restoreState struct {
	// Time is when the conductor's backup was taken.
	Time time.Time `json:"time"`
	// Snapshots is the snapshot for each workload.
	Snapshots map[string]string `json:"snapshots"`
	// Done are workloads already restored.
	Done map[string]bool `json:"done,omitempty"`
	// Dir is the directory with the repository served to the hosts: empty for
	// the backup disk, otherwise the copy of the cloud copy in the conductor.
	Dir string `json:"dir,omitempty"`
}

type restorer struct {
	mu     sync.Mutex
	server *http.Server
	url    string
}

func (env *Env) loadRestoreState() (*restoreState, error) {
	b, err := os.ReadFile(filepath.Join(env.StateDir, restoreStateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st restoreState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if st.Done == nil {
		st.Done = map[string]bool{}
	}
	return &st, nil
}

// resticSource is a repository to restore from: the backup disk, the cloud
// copy or the copy of it in the conductor.
type resticSource struct {
	Repo string
	// Env is the S3 keys for the cloud copy.
	Env []string
}

func diskSource() resticSource {
	return resticSource{Repo: filepath.Join(restoreDiskDir, backupstore.RepoName)}
}

// localRepo runs restic against the repository on the backup disk in the conductor.
func localRepo(ctx context.Context, password string, args ...string) ([]byte, error) {
	return diskSource().run(ctx, password, args...)
}

// run runs restic against the repository. The password also applies to --from-repo.
func (src resticSource) run(ctx context.Context, password string, args ...string) ([]byte, error) {
	f, err := os.CreateTemp("", "ec-key-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString(password + "\n"); err != nil {
		return nil, err
	}
	_ = f.Close()
	cmd := exec.CommandContext(ctx, "restic", append([]string{"-r", src.Repo, "--no-cache"}, args...)...)
	cmd.Env = append(append(os.Environ(), "RESTIC_PASSWORD_FILE="+f.Name(), "RESTIC_FROM_PASSWORD_FILE="+f.Name()), src.Env...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			msg := strings.TrimSpace(string(ee.Stderr))
			if strings.Contains(msg, "wrong password") || strings.Contains(msg, "no key found") {
				return nil, errors.New("wrong recovery key")
			}
			if strings.Contains(msg, "Access Denied") || strings.Contains(msg, "InvalidAccessKeyId") || strings.Contains(msg, "SignatureDoesNotMatch") {
				return nil, errors.New("the bucket refused the keys; check the access key id and the secret access key")
			}
			return nil, fmt.Errorf("restic %s: %s", args[0], lastLine(msg))
		}
		return nil, err
	}
	return out, nil
}

func lastLine(s string) string {
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}

type resticSnapshot struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Tags     []string  `json:"tags"`
	Paths    []string  `json:"paths"`
}

func (s resticSnapshot) workload() string {
	for _, t := range s.Tags {
		if w, ok := strings.CutPrefix(t, "arbetslast:"); ok {
			return oldnames.Workload(w)
		}
	}
	return ""
}

// pickSnapshots chooses for each workload the latest backup taken at most
// restoreWindow after the conductor's.
func pickSnapshots(all []resticSnapshot, at time.Time) map[string]string {
	best := map[string]resticSnapshot{}
	for _, s := range all {
		w := s.workload()
		if w == "" || w == conductorWorkload || s.Time.After(at.Add(restoreWindow)) {
			continue
		}
		if b, ok := best[w]; !ok || s.Time.After(b.Time) {
			best[w] = s
		}
	}
	out := map[string]string{}
	for w, s := range best {
		out[w] = s.ID
	}
	return out
}

// startStep is the plan's first step: blank slate or restore.
func (env *Env) startStep(ctx context.Context, sc *plan.StepContext) error {
	val, err := sc.Ask(ctx, plan.Question{
		ID:      "start.choice",
		Prompt:  "Should the company be built from a blank slate or restored from backup?",
		Help:    "Choose Restore from backup if the company already ran EmergencyCompany and has a backup disk (EC-BACKUP-…) and the 24-word recovery key. Everything is then built up again with users, passkeys, files and chat from the backup.",
		Choices: []string{startBlank, startRestore},
		Default: startBlank,
	})
	if err != nil || val != startRestore {
		return err
	}
	if st, err := env.loadRestoreState(); err != nil || st != nil {
		// The state has already been read back (the conductor has restarted).
		if st != nil {
			sc.Progress(1, fmt.Sprintf("Restoring the company as it was %s. The services' data is read back when they start.", st.Time.Local().Format("2006-01-02 15:04")))
		}
		return err
	}
	kalla, err := sc.Ask(ctx, plan.Question{
		ID:      "start.source",
		Prompt:  "Where is the backup?",
		Help:    "The backup disk is fastest. Choose the cloud copy if no backup disk survived; the conductor then downloads a night's backup from the S3 bucket.",
		Choices: []string{startFromDisk, startFromCloud},
		Default: startFromDisk,
	})
	if err != nil {
		return err
	}
	src := diskSource()
	if kalla == startFromCloud {
		if src, err = env.askCloudSource(ctx, sc); err != nil {
			return err
		}
	} else if _, err := sc.Ask(ctx, plan.Question{
		ID:      "start.disk",
		Prompt:  "Plug the latest backup disk into the conductor",
		Help:    "The disk was labelled EC-BACKUP-1, EC-BACKUP-2 and so on when it was prepared. Take the one kept off site if you are unsure whether the attacker got at the other one.",
		Choices: []string{"The disk is plugged in"},
		Validate: func(string) error {
			if _, err := os.Stat(filepath.Join(restoreDiskDir, backupstore.MarkerFile)); err != nil {
				return errors.New("no backup disk is visible in the conductor yet; wait a few seconds after plugging it in")
			}
			if _, err := os.Stat(filepath.Join(restoreDiskDir, backupstore.RepoName, "config")); err != nil {
				return errors.New("the backup disk has no repository; it was prepared but never got a backup")
			}
			return nil
		},
	}); err != nil {
		return err
	}
	var key string
	if _, err := sc.Ask(ctx, plan.Question{
		ID:     "start.key",
		Prompt: "Enter the recovery key (24 words)",
		Help:   "The words from the paper printed when the company was built, with spaces between the words.",
		Secret: true,
		Validate: func(v string) error {
			k, err := normalizeBackupKey(v)
			if err != nil {
				return err
			}
			if _, err := src.run(ctx, k, "cat", "config"); err != nil {
				return err
			}
			key = k
			return nil
		},
	}); err != nil {
		return err
	}
	if key == "" {
		return errors.New("the recovery key is missing; answer the question again")
	}
	all, err := src.snapshots(ctx, key)
	if err != nil {
		return err
	}
	var own []resticSnapshot
	for _, s := range all {
		if s.workload() == conductorWorkload {
			own = append(own, s)
		}
	}
	if len(own) == 0 {
		return errors.New("the repository has no backup of the conductor")
	}
	sort.Slice(own, func(i, j int) bool { return own[i].Time.After(own[j].Time) })
	choices := make([]string, 0, len(own))
	byLabel := map[string]resticSnapshot{}
	for _, s := range own {
		l := s.Time.Local().Format("2006-01-02 15:04") + " (" + s.ID[:8] + ")"
		choices = append(choices, l)
		byLabel[l] = s
	}
	when, err := sc.Ask(ctx, plan.Question{
		ID:      "start.time",
		Prompt:  "Which backup should be read back?",
		Help:    "The latest is preselected. If the attacker has been inside for a while, choose a backup from before the first alert in socd.",
		Choices: choices,
		Default: choices[0],
	})
	if err != nil {
		return err
	}
	snap, ok := byLabel[when]
	if !ok {
		return errors.New("unknown time")
	}
	picked := pickSnapshots(all, snap.Time)
	dir := ""
	if kalla == startFromCloud {
		// The hosts do not reach the bucket until the firewall is up, so the night
		// is copied to the conductor and served from there as a backup disk.
		sc.Progress(0.2, "downloading the backup from "+when+" from the cloud copy; this can take a while")
		dir = filepath.Join(env.StateDir, cloudCopyDir)
		if snap, picked, err = copyFromCloud(ctx, src, key, dir, snap, picked); err != nil {
			return fmt.Errorf("download the cloud copy: %w", err)
		}
		src = resticSource{Repo: filepath.Join(dir, backupstore.RepoName)}
		// Before applyRestoredState: the plan is saved when the question is answered.
		if _, err := sc.Ask(ctx, plan.Question{
			ID:      "start.network",
			Prompt:  "Connect the conductor to the new network's switch",
			Help:    "The backup is downloaded. The conductor must now be in the same network as the hosts, not in the network with internet.",
			Choices: []string{"The conductor is in the new network"},
		}); err != nil {
			return err
		}
	}
	sc.Progress(0.6, "reading back the conductor's state from "+when)
	tmp, err := os.MkdirTemp("", "ec-aterstall-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if _, err := src.run(ctx, key, "restore", snap.ID, "--target", tmp); err != nil {
		return err
	}
	if len(snap.Paths) != 1 {
		return errors.New("the conductor's backup has the wrong format")
	}
	if err := env.applyRestoredState(filepath.Join(tmp, snap.Paths[0]), snap.Time, picked, dir); err != nil {
		return err
	}
	sc.Progress(1, "The conductor's state is read back. The conductor restarts and continues with the plan.")
	if env.Restart != nil {
		env.Restart()
	}
	return nil
}

// applyRestoredState copies in the state read back from old, writes the
// restore and builds a new plan with the old answers.
func (env *Env) applyRestoredState(old string, at time.Time, snaps map[string]string, dir string) error {
	for _, n := range restoreFiles {
		src := filepath.Join(old, n)
		if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		dst := filepath.Join(env.StateDir, n)
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	if err := writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), restoreState{Time: at, Snapshots: snaps, Dir: dir}); err != nil {
		return err
	}
	var saved plan.Saved
	if b, err := os.ReadFile(filepath.Join(old, "plan.json")); err == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			return err
		}
	}
	answers := map[string]string{"start.choice": startRestore}
	for k, v := range saved.Answers {
		// The hosts and their network cards are new. The plan may be from an
		// older conductor with Swedish question IDs.
		k = company.QuestionID(k)
		if strings.HasPrefix(k, "host.") || strings.HasSuffix(k, "Host") || k == conductor.QLAN || k == conductor.QWAN || strings.HasPrefix(k, "start.") {
			continue
		}
		answers[k] = v
	}
	return plan.FileStore{Path: filepath.Join(env.StateDir, "plan.json")}.Save(plan.Saved{
		Steps:   map[string]plan.Status{},
		Answers: answers,
	})
}

// restoreBeforeDeploy reads back a workload's /data before it starts, when
// the whole company is restored. Postgres is read back afterwards
// (restoreAfterDeploy), because psql needs a running database.
func (env *Env) restoreBeforeDeploy(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) error {
	if !w.Data || hostbackup.MethodFor(w.Name) == agentapi.BackupPgDump {
		return nil
	}
	return env.restoreWorkload(ctx, sc, s, w.Name)
}

func (env *Env) restoreAfterDeploy(ctx context.Context, sc *plan.StepContext, s *conductor.Site, w agentapi.Workload) error {
	if !w.Data || hostbackup.MethodFor(w.Name) != agentapi.BackupPgDump {
		return nil
	}
	// The database takes a while to start the first time.
	return waitFor(ctx, 3*time.Minute, func() error { return env.restoreWorkload(ctx, sc, s, w.Name) })
}

func (env *Env) restoreWorkload(ctx context.Context, sc *plan.StepContext, s *conductor.Site, name string) error {
	st, err := env.loadRestoreState()
	if err != nil || st == nil || st.Done[name] {
		return err
	}
	id, ok := st.Snapshots[name]
	if !ok {
		return nil
	}
	url, err := env.restoreServer(s)
	if err != nil {
		return err
	}
	pw, err := env.backupPassword()
	if err != nil {
		return err
	}
	cli, err := env.Hosts.CA().IssueKeyPair(s.Host, pki.Client, nil, 24*time.Hour)
	if err != nil {
		return err
	}
	keyPEM, err := pki.EncodeKey(cli.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return err
	}
	sc.Progress(0.3, "reading back "+name+" from the backup")
	res, err := s.Client.Restore(ctx, agentapi.RestoreRequest{
		BackupRequest: agentapi.BackupRequest{Repository: "rest:" + url + "/" + backupstore.RepoName + "/", Password: pw,
			CA: string(pki.EncodeCert(env.Hosts.CA().Cert)), Cert: string(pki.EncodeCert(cli.Leaf)), Key: string(keyPEM)},
		Workload: name, Snapshot: id,
	})
	if err != nil {
		return fmt.Errorf("restore %s: %w", name, err)
	}
	sc.Log.Info("restored from backup", "workload", name, "snapshot", id, "target", res.Target)
	st.Done[name] = true
	if err := writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), st); err != nil {
		return err
	}
	if len(st.Done) >= len(st.Snapshots) {
		return env.finishRestore(sc.Log)
	}
	return nil
}

// finishRestore removes the copy of the cloud copy in the conductor and stops
// serving the repository when all services are restored, or at the latest at
// the first nightly backup after the restore.
func (env *Env) finishRestore(log *slog.Logger) error {
	st, err := env.loadRestoreState()
	if err != nil || st == nil || st.Dir == "" {
		return err
	}
	env.restoring.mu.Lock()
	if env.restoring.server != nil {
		_ = env.restoring.server.Close()
		env.restoring.server, env.restoring.url = nil, ""
	}
	env.restoring.mu.Unlock()
	if err := os.RemoveAll(st.Dir); err != nil {
		return err
	}
	if log != nil {
		log.Info("the copy of the cloud copy is removed from the conductor", "directory", st.Dir)
	}
	st.Dir = ""
	return writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), st)
}

// restoreServer serves the backup disk (or the copy of the cloud copy) in the
// conductor to the hosts, with
// the conductor's CA, while the restore is ongoing.
func (env *Env) restoreServer(s *conductor.Site) (string, error) {
	env.restoring.mu.Lock()
	defer env.restoring.mu.Unlock()
	if env.restoring.url != "" {
		return env.restoring.url, nil
	}
	// The conductor's address towards the host.
	c, err := net.Dial("udp", net.JoinHostPort(s.HostIP, "9"))
	if err != nil {
		return "", err
	}
	ip := c.LocalAddr().(*net.UDPAddr).IP.String()
	_ = c.Close()
	cert, err := env.Hosts.CA().IssueKeyPair("dirigent", pki.Server, []string{ip}, 7*24*time.Hour)
	if err != nil {
		return "", err
	}
	var names []string
	for _, h := range env.Hosts.List() {
		names = append(names, h.Name)
	}
	dir := restoreDiskDir
	if st, err := env.loadRestoreState(); err == nil && st != nil && st.Dir != "" {
		dir = st.Dir
	}
	l := backupstore.New(dir, names, nil)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, restorePort))
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: l, ReadHeaderTimeout: 30 * time.Second, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		ClientCAs: env.Hosts.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	env.restoring.server = srv
	env.restoring.url = "https://" + net.JoinHostPort(ip, restorePort)
	return env.restoring.url, nil
}

func (src resticSource) snapshots(ctx context.Context, password string) ([]resticSnapshot, error) {
	out, err := src.run(ctx, password, "snapshots", "--json")
	if err != nil {
		return nil, err
	}
	var all []resticSnapshot
	if err := json.Unmarshal(out, &all); err != nil {
		return nil, err
	}
	return all, nil
}

// askCloudSource asks for the bucket and the keys. The conductor needs
// internet to reach it.
func (env *Env) askCloudSource(ctx context.Context, sc *plan.StepContext) (resticSource, error) {
	hink, err := sc.Ask(ctx, plan.Question{
		ID:     "start.cloud.bucket",
		Prompt: "The cloud copy's bucket",
		Help: "The same address that was entered when the cloud copy was set up, for example s3.eu-north-1.amazonaws.com/example-backup. " +
			"The conductor must reach the internet: connect it for now to a network with internet and DHCP, for example a mobile router, but not to the infected network.",
		Validate: func(v string) error { _, err := normalizeBucket(v); return err },
	})
	if err != nil {
		return resticSource{}, err
	}
	hink, _ = normalizeBucket(hink)
	vals := map[string]string{}
	for _, q := range []struct{ id, env, prompt string }{
		{"start.moln.nyckel", "AWS_ACCESS_KEY_ID", "The access key id"},
		{"start.moln.hemlighet", "AWS_SECRET_ACCESS_KEY", "The secret access key"},
	} {
		v, err := sc.Ask(ctx, plan.Question{ID: q.id, Prompt: q.prompt, Secret: true,
			Help: "The key that may read the bucket. The old one is in the secrets vault, which has not been read back yet; create a new one at the provider if nobody has it."})
		if err != nil {
			return resticSource{}, err
		}
		vals[q.env] = strings.TrimSpace(v)
	}
	return resticSource{Repo: cloudRepo(hink),
		Env: []string{"AWS_ACCESS_KEY_ID=" + vals["AWS_ACCESS_KEY_ID"], "AWS_SECRET_ACCESS_KEY=" + vals["AWS_SECRET_ACCESS_KEY"]}}, nil
}

// copyFromCloud copies the conductor's backup and the services' from the same
// night to a repository in dir. The copies get new ids; the new ones are returned.
func copyFromCloud(ctx context.Context, cloud resticSource, key, dir string, own resticSnapshot, picked map[string]string) (resticSnapshot, map[string]string, error) {
	if err := os.RemoveAll(dir); err != nil {
		return resticSnapshot{}, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return resticSnapshot{}, nil, err
	}
	// The marker makes the backup store serve the directory as a disk.
	if err := writeJSONFile(filepath.Join(dir, backupstore.MarkerFile), backupstore.Marker{Label: "molnkopian", Prepared: time.Now()}); err != nil {
		return resticSnapshot{}, nil, err
	}
	local := resticSource{Repo: filepath.Join(dir, backupstore.RepoName), Env: cloud.Env}
	if _, err := local.run(ctx, key, "init", "--from-repo", cloud.Repo, "--copy-chunker-params"); err != nil {
		return resticSnapshot{}, nil, err
	}
	ids := []string{own.ID}
	for _, id := range picked {
		ids = append(ids, id)
	}
	if _, err := local.run(ctx, key, append([]string{"copy", "--from-repo", cloud.Repo}, ids...)...); err != nil {
		return resticSnapshot{}, nil, err
	}
	all, err := local.snapshots(ctx, key)
	if err != nil {
		return resticSnapshot{}, nil, err
	}
	for _, s := range all {
		if s.workload() == conductorWorkload && s.Time.Equal(own.Time) {
			return s, pickSnapshots(all, s.Time), nil
		}
	}
	return resticSnapshot{}, nil, errors.New("the conductor's backup was not included in the copy")
}
