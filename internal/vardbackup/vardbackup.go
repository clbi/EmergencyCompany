// Package vardbackup tar backup av en värds arbetslaster med restic till
// backuplagret (se ADR 0014). Varje arbetslast får en egen ögonblicksbild,
// märkt med värd, arbetslast och dirigentens planversion.
package vardbackup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/runtime"
)

// DefaultRestic är restic i tjänsternas rotkatalog på USB-minnet.
const DefaultRestic = runtime.DefaultServiceRootfs + "/restic"

// ErrBusy betyder att en backup redan pågår.
var ErrBusy = errors.New("en backup pågår redan")

// MethodFor väljer sätt att ta backup efter arbetslastens namn: Postgres och
// Samba AD med sina egna verktyg, filservern utan paus och resten med paus.
func MethodFor(name string) agentapi.BackupMethod {
	switch {
	case strings.HasSuffix(name, "-db"):
		return agentapi.BackupPgDump
	case name == "sambaad":
		return agentapi.BackupSamba
	case name == "filserver":
		return agentapi.BackupLive
	}
	return agentapi.BackupPause
}

// Backup tar backuper, en i taget.
type Backup struct {
	// Restic är sökvägen till restic. Tom betyder DefaultRestic, eller restic
	// i PATH om den inte finns.
	Restic string
	// Container är podman (standard) eller docker.
	Container string
	// Runtime används för att lista arbetslasterna och se om de kör.
	Runtime runtime.Runtime
	// DataRoot är värdagentens katalog för arbetslaster (<namn>/data).
	DataRoot string
	// StateDir är värdagentens katalog; restic har sin cache där.
	StateDir string
	// Hostname märker backuperna. Tom betyder os.Hostname.
	Hostname string
	// Timeout är längsta tiden för en arbetslast. Standard är sex timmar.
	// restic försöker igen om backuplagret inte svarar, så utan gräns kan
	// en backup hänga kvar till nästa natt.
	Timeout time.Duration
	Log     *slog.Logger

	mu     sync.Mutex
	status agentapi.BackupStatus
	// restoring är sant medan en återställning pågår (se Restore).
	restoring bool
}

// Status returnerar tillståndet för den senaste backupen.
func (b *Backup) Status() agentapi.BackupStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.status
	s.Results = append([]agentapi.WorkloadBackup(nil), s.Results...)
	return s
}

// Start kontrollerar begäran och tar backupen i bakgrunden.
func (b *Backup) Start(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	if err := validate(req); err != nil {
		return agentapi.BackupStatus{}, err
	}
	b.mu.Lock()
	if b.status.State == agentapi.BackupRunning || b.restoring {
		b.mu.Unlock()
		return agentapi.BackupStatus{}, ErrBusy
	}
	b.status = agentapi.BackupStatus{State: agentapi.BackupRunning, Started: time.Now().UTC()}
	s := b.status
	b.mu.Unlock()
	go b.run(context.WithoutCancel(ctx), req)
	return s, nil
}

// Run tar backupen och väntar tills den är klar.
func (b *Backup) Run(ctx context.Context, req agentapi.BackupRequest) (agentapi.BackupStatus, error) {
	if _, err := b.Start(ctx, req); err != nil {
		return agentapi.BackupStatus{}, err
	}
	for {
		if s := b.Status(); s.State != agentapi.BackupRunning {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return b.Status(), ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func validate(req agentapi.BackupRequest) error {
	switch {
	case req.Repository == "":
		return errors.New("förråd saknas")
	case req.Password == "":
		return errors.New("förrådets lösenord saknas")
	case (req.Cert == "") != (req.Key == ""):
		return errors.New("klientcertifikatet behöver både certifikat och nyckel")
	case strings.ContainsAny(req.PlanVersion, ", \t\n"):
		return fmt.Errorf("ogiltig planversion %q", req.PlanVersion)
	}
	for _, w := range req.Workloads {
		if err := runtime.ValidateName(w.Name); err != nil {
			return err
		}
		switch w.Method {
		case "", agentapi.BackupPause, agentapi.BackupLive, agentapi.BackupPgDump, agentapi.BackupSamba:
		default:
			return fmt.Errorf("okänt sätt att ta backup %q för %s", w.Method, w.Name)
		}
	}
	return nil
}

func (b *Backup) log() *slog.Logger {
	if b.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return b.Log
}

func (b *Backup) restic() string {
	if b.Restic != "" {
		return b.Restic
	}
	if _, err := os.Stat(DefaultRestic); err == nil {
		return DefaultRestic
	}
	return "restic"
}

func (b *Backup) container() string {
	if b.Container == "" {
		return "podman"
	}
	return b.Container
}

func (b *Backup) dataDir(name string) string {
	root := b.DataRoot
	if root == "" {
		root = runtime.DefaultDataRoot
	}
	return filepath.Join(root, name, "data")
}

func (b *Backup) finish(results []agentapi.WorkloadBackup, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.status.Finished = time.Now().UTC()
	b.status.Results = results
	b.status.State = agentapi.BackupDone
	if err != nil {
		b.status.State = agentapi.BackupFailed
		b.status.Results = append(results, agentapi.WorkloadBackup{State: agentapi.BackupFailed, Detail: err.Error()})
		return
	}
	for _, r := range results {
		if r.State == agentapi.BackupFailed {
			b.status.State = agentapi.BackupFailed
		}
	}
}

func (b *Backup) run(ctx context.Context, req agentapi.BackupRequest) {
	env, cleanup, err := b.environment(req)
	if err != nil {
		b.log().Error("backup misslyckades", "fel", err)
		b.finish(nil, err)
		return
	}
	defer cleanup()
	list := req.Workloads
	if len(list) == 0 {
		if list, err = b.all(ctx); err != nil {
			b.log().Error("backup misslyckades", "fel", err)
			b.finish(nil, err)
			return
		}
	}
	var results []agentapi.WorkloadBackup
	for _, w := range list {
		if w.Method == "" {
			w.Method = MethodFor(w.Name)
		}
		start := time.Now()
		timeout := b.Timeout
		if timeout <= 0 {
			timeout = 6 * time.Hour
		}
		wctx, cancel := context.WithTimeout(ctx, timeout)
		r, err := b.one(wctx, env, req, w)
		cancel()
		r.Name, r.Method, r.Finished = w.Name, w.Method, time.Now().UTC()
		r.Seconds = r.Finished.Sub(start).Round(time.Millisecond).Seconds()
		if err != nil {
			r.State, r.Detail = agentapi.BackupFailed, err.Error()
			b.log().Error("backup misslyckades", "arbetslast", w.Name, "sätt", string(w.Method), "fel", err)
		} else {
			r.State = agentapi.BackupDone
			b.log().Info("backup klar", "arbetslast", w.Name, "sätt", string(w.Method), "filer_andrade", r.FilesChanged,
				"byte", r.Bytes, "ögonblicksbild", r.Snapshot, "sekunder", r.Seconds)
		}
		results = append(results, r)
	}
	b.finish(results, nil)
}

// all listar containrarna som har en datakatalog.
func (b *Backup) all(ctx context.Context) ([]agentapi.BackupWorkload, error) {
	if b.Runtime == nil {
		return nil, errors.New("inga arbetslaster angivna")
	}
	ws, err := b.Runtime.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []agentapi.BackupWorkload
	for _, w := range ws {
		if w.Kind != agentapi.Container {
			continue
		}
		if fi, err := os.Stat(b.dataDir(w.Name)); err == nil && fi.IsDir() {
			out = append(out, agentapi.BackupWorkload{Name: w.Name})
		}
	}
	return out, nil
}

// environment skriver lösenord och certifikat till en tillfällig katalog
// som bara root kan läsa, och ger restic:s miljövariabler.
func (b *Backup) environment(req agentapi.BackupRequest) ([]string, func(), error) {
	dir, err := os.MkdirTemp("", "ec-backup-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	write := func(name, content string) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, []byte(content), 0o600)
	}
	cache := filepath.Join(b.StateDir, "restic-cache")
	if b.StateDir == "" {
		cache = filepath.Join(dir, "cache")
	}
	// Värdagentens egen miljö följer med, eftersom restic startar podman
	// för pg_dump, men inga restic-inställningar utifrån.
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "RESTIC_") && !strings.HasPrefix(e, "HOME=") {
			env = append(env, e)
		}
	}
	env = append(env,
		"HOME="+dir,
		"RESTIC_REPOSITORY="+req.Repository,
		"RESTIC_CACHE_DIR="+cache,
		"RESTIC_PROGRESS_FPS=0.01",
	)
	p, err := write("losenord", req.Password)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	env = append(env, "RESTIC_PASSWORD_FILE="+p)
	if req.CA != "" {
		if p, err = write("ca.crt", req.CA); err != nil {
			cleanup()
			return nil, nil, err
		}
		env = append(env, "RESTIC_CACERT="+p)
	}
	if req.Cert != "" {
		// restic vill ha certifikat och nyckel i samma fil.
		if p, err = write("klient.pem", strings.TrimSpace(req.Cert)+"\n"+strings.TrimSpace(req.Key)+"\n"); err != nil {
			cleanup()
			return nil, nil, err
		}
		env = append(env, "RESTIC_TLS_CLIENT_CERT="+p)
	}
	return env, cleanup, nil
}

func (b *Backup) hostname() string {
	if b.Hostname != "" {
		return b.Hostname
	}
	h, _ := os.Hostname()
	return h
}

// one tar backup av en arbetslast.
func (b *Backup) one(ctx context.Context, env []string, req agentapi.BackupRequest, w agentapi.BackupWorkload) (agentapi.WorkloadBackup, error) {
	dir := b.dataDir(w.Name)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return agentapi.WorkloadBackup{}, fmt.Errorf("arbetslasten har ingen datakatalog (%s)", dir)
	}
	ctr := runtime.Prefix + w.Name
	args := []string{"backup", "--json", "--host", b.hostname(),
		"--tag", "vard:" + b.hostname(), "--tag", "arbetslast:" + w.Name}
	if req.PlanVersion != "" {
		args = append(args, "--tag", "plan:"+req.PlanVersion)
	}
	switch w.Method {
	case agentapi.BackupLive:
		args = append(args, dir)
	case agentapi.BackupPause:
		resume, err := b.pause(ctx, w.Name)
		if err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		defer resume()
		args = append(args, dir)
	case agentapi.BackupPgDump:
		// restic skapar ingen ögonblicksbild om pg_dump misslyckas.
		args = append(args, "--stdin-filename", w.Name+".sql", "--stdin-from-command", "--",
			b.container(), "exec", ctr, "sh", "-c", `pg_dump --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB"`)
	case agentapi.BackupSamba:
		out := filepath.Join(dir, "backup")
		if err := os.RemoveAll(out); err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		if err := os.MkdirAll(out, 0o700); err != nil {
			return agentapi.WorkloadBackup{}, err
		}
		defer func() { _ = os.RemoveAll(out) }()
		if msg, err := b.exec(ctx, b.container(), "exec", ctr, "samba-tool", "domain", "backup", "offline",
			"--targetdir=/data/backup", "--configfile=/data/samba/etc/smb.conf"); err != nil {
			return agentapi.WorkloadBackup{}, fmt.Errorf("samba-tool domain backup offline: %s", msg)
		}
		args = append(args, out)
	}
	return b.resticBackup(ctx, env, args)
}

// pause pausar containern om den kör. resume startar den igen.
func (b *Backup) pause(ctx context.Context, name string) (func(), error) {
	if b.Runtime != nil {
		s, err := b.Runtime.Get(ctx, name)
		if err != nil && !errors.Is(err, runtime.ErrNotFound) {
			return nil, err
		}
		if err != nil || s.State != agentapi.Running {
			return func() {}, nil // står den still är datan redan hel
		}
	}
	ctr := runtime.Prefix + name
	if msg, err := b.exec(ctx, b.container(), "pause", ctr); err != nil {
		return nil, fmt.Errorf("pausa %s: %s", ctr, msg)
	}
	return func() {
		// Startas alltid igen, även om backupen avbröts.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if msg, err := b.exec(uctx, b.container(), "unpause", ctr); err != nil {
			b.log().Error("kunde inte starta containern efter backup", "arbetslast", name, "fel", msg)
		}
	}, nil
}

func (b *Backup) exec(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return msg, err
	}
	return "", nil
}

// summary är restic:s sammanfattning i --json-läge.
type summary struct {
	MessageType  string `json:"message_type"`
	FilesNew     int64  `json:"files_new"`
	FilesChanged int64  `json:"files_changed"`
	DataAdded    int64  `json:"data_added"`
	SnapshotID   string `json:"snapshot_id"`
	Error        struct {
		Message string `json:"message"`
	} `json:"error"`
	Item string `json:"item"`
}

func (b *Backup) resticBackup(ctx context.Context, env []string, args []string) (agentapi.WorkloadBackup, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, b.restic(), args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	var r agentapi.WorkloadBackup
	var warnings []string
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var m summary
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.MessageType {
		case "summary":
			r.FilesChanged = m.FilesNew + m.FilesChanged
			r.Bytes = m.DataAdded
			r.Snapshot = m.SnapshotID
		case "error":
			if len(warnings) < 3 {
				warnings = append(warnings, strings.TrimSpace(m.Item+": "+m.Error.Message))
			}
		}
	}
	if runErr != nil {
		var ee *exec.ExitError
		// Kod 3: ögonblicksbilden skapades men några filer gick inte att läsa.
		if errors.As(runErr, &ee) && ee.ExitCode() == 3 && r.Snapshot != "" {
			r.Detail = "några filer kunde inte läsas: " + strings.Join(warnings, "; ")
			return r, nil
		}
		msg := lastLines(stderr.String(), 3)
		if msg == "" {
			msg = runErr.Error()
		}
		return r, fmt.Errorf("restic: %s", msg)
	}
	if r.Snapshot == "" {
		return r, errors.New("restic skapade ingen ögonblicksbild")
	}
	return r, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}
