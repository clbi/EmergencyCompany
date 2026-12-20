package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/backuplager"
	"github.com/clbi/emergencycompany/internal/vardbackup"
)

// Återställ hela företaget från en backupdisk när dirigenten installeras
// (ADR 0014). Teknikern sätter i backupdisken i dirigenten och väljer
// "Återställ från backup" i planens första fråga. Dirigenten läser
// tillbaka sitt eget tillstånd, startar om och kör planen som vanligt, men
// varje tjänst med data får sin /data återställd innan den startar.

const (
	restoreStateFile = "aterstallning.json"
	startBlank       = "Börja från blankt papper"
	startRestore     = "Återställ från backup"
	// restorePort är där dirigenten delar ut backupdisken till värdarna
	// medan företaget återställs.
	restorePort = "7445"
	// restoreWindow är hur långt efter dirigentens backup en tjänsts backup
	// får vara tagen för att höra till samma natt.
	restoreWindow = 12 * time.Hour
)

// restoreFiles är det i dirigentens tillstånd som läses tillbaka. Värdarna
// (hosts.json) paras om, och planens tillstånd byggs om med svaren.
var restoreFiles = []string{"hemligheter.json", companyCAFile, "katalog.json", "m365.json", "exportpaket.json",
	"oidc.json", "backup.json", backuplagerFile, backupDisksFile, "pki"}

// restoreState är en pågående återställning.
// restoreDiskDir är där backupdisken syns i dirigenten (samma udev-regel som
// på värdarna). Byts ut i testerna.
var restoreDiskDir = backupDiskHostDir

type restoreState struct {
	// Time är när dirigentens backup togs.
	Time time.Time `json:"time"`
	// Snapshots är ögonblicksbilden för varje arbetslast.
	Snapshots map[string]string `json:"snapshots"`
	// Done är arbetslaster som redan återställts.
	Done map[string]bool `json:"done,omitempty"`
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

// localRepo kör restic mot förrådet på backupdisken i dirigenten.
func localRepo(ctx context.Context, password string, args ...string) ([]byte, error) {
	f, err := os.CreateTemp("", "ec-nyckel-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString(password + "\n"); err != nil {
		return nil, err
	}
	_ = f.Close()
	cmd := exec.CommandContext(ctx, "restic", append([]string{"-r", filepath.Join(restoreDiskDir, backuplager.RepoName), "--no-cache"}, args...)...)
	cmd.Env = append(os.Environ(), "RESTIC_PASSWORD_FILE="+f.Name())
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			msg := strings.TrimSpace(string(ee.Stderr))
			if strings.Contains(msg, "wrong password") || strings.Contains(msg, "no key found") {
				return nil, errors.New("fel återställningsnyckel")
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
			return w
		}
	}
	return ""
}

// pickSnapshots väljer för varje arbetslast den senaste backupen som togs
// senast restoreWindow efter dirigentens.
func pickSnapshots(all []resticSnapshot, at time.Time) map[string]string {
	best := map[string]resticSnapshot{}
	for _, s := range all {
		w := s.workload()
		if w == "" || w == dirigentWorkload || w == "sambaad" || s.Time.After(at.Add(restoreWindow)) {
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

// startStep är planens första steg: blankt papper eller återställning.
func (env *Env) startStep(ctx context.Context, sc *plan.StepContext) error {
	val, err := sc.Ask(ctx, plan.Question{
		ID:      "start.val",
		Prompt:  "Ska företaget byggas upp från blankt papper eller återställas från backup?",
		Help:    "Välj Återställ från backup om företaget redan körde EmergencyCompany och har en backupdisk (EC-BACKUP-…) och återställningsnyckeln på 24 ord. Allt byggs då upp igen med användare, passkeys, filer och chatt från backupen.",
		Choices: []string{startBlank, startRestore},
		Default: startBlank,
	})
	if err != nil || val != startRestore {
		return err
	}
	if st, err := env.loadRestoreState(); err != nil || st != nil {
		// Tillståndet är redan tillbakaläst (dirigenten har startat om).
		if st != nil {
			sc.Progress(1, fmt.Sprintf("Återställer företaget som det var %s. Tjänsternas data läses tillbaka när de startar.", st.Time.Local().Format("2006-01-02 15:04")))
		}
		return err
	}
	if _, err := sc.Ask(ctx, plan.Question{
		ID:      "start.disk",
		Prompt:  "Sätt i den senaste backupdisken i dirigenten",
		Help:    "Disken märktes EC-BACKUP-1, EC-BACKUP-2 och så vidare när den förbereddes. Ta den som förvarats utanför huset om du är osäker på om angriparen kommit åt den andra.",
		Choices: []string{"Disken sitter i"},
		Validate: func(string) error {
			if _, err := os.Stat(filepath.Join(restoreDiskDir, backuplager.MarkerFile)); err != nil {
				return errors.New("ingen backupdisk syns i dirigenten än; vänta några sekunder efter att den satts i")
			}
			if _, err := os.Stat(filepath.Join(restoreDiskDir, backuplager.RepoName, "config")); err != nil {
				return errors.New("backupdisken har inget förråd; den förbereddes men fick aldrig någon backup")
			}
			return nil
		},
	}); err != nil {
		return err
	}
	var key string
	if _, err := sc.Ask(ctx, plan.Question{
		ID:     "start.nyckel",
		Prompt: "Skriv återställningsnyckeln (24 ord)",
		Help:   "Orden från papperet som skrevs ut när företaget byggdes upp, med mellanslag mellan orden.",
		Secret: true,
		Validate: func(v string) error {
			k, err := normalizeBackupKey(v)
			if err != nil {
				return err
			}
			if _, err := localRepo(ctx, k, "cat", "config"); err != nil {
				return err
			}
			key = k
			return nil
		},
	}); err != nil {
		return err
	}
	if key == "" {
		return errors.New("återställningsnyckeln saknas; svara på frågan igen")
	}
	out, err := localRepo(ctx, key, "snapshots", "--json")
	if err != nil {
		return err
	}
	var all []resticSnapshot
	if err := json.Unmarshal(out, &all); err != nil {
		return err
	}
	var own []resticSnapshot
	for _, s := range all {
		if s.workload() == dirigentWorkload {
			own = append(own, s)
		}
	}
	if len(own) == 0 {
		return errors.New("backupdisken har ingen backup av dirigenten")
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
		ID:      "start.tidpunkt",
		Prompt:  "Vilken backup ska läsas tillbaka?",
		Help:    "Den senaste är förvald. Har angriparen varit inne en tid, välj en backup från innan det första larmet i socd.",
		Choices: choices,
		Default: choices[0],
	})
	if err != nil {
		return err
	}
	snap, ok := byLabel[when]
	if !ok {
		return errors.New("okänd tidpunkt")
	}
	sc.Progress(0.3, "läser tillbaka dirigentens tillstånd från "+when)
	tmp, err := os.MkdirTemp("", "ec-aterstall-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if _, err := localRepo(ctx, key, "restore", snap.ID, "--target", tmp); err != nil {
		return err
	}
	if len(snap.Paths) != 1 {
		return errors.New("dirigentens backup har fel form")
	}
	if err := env.applyRestoredState(filepath.Join(tmp, snap.Paths[0]), snap.Time, pickSnapshots(all, snap.Time)); err != nil {
		return err
	}
	sc.Progress(1, "Dirigentens tillstånd är tillbakaläst. Dirigenten startar om och fortsätter med planen.")
	if env.Restart != nil {
		env.Restart()
	}
	return nil
}

// applyRestoredState kopierar in det tillbakalästa tillståndet från old,
// skriver återställningen och bygger en ny plan med de gamla svaren.
func (env *Env) applyRestoredState(old string, at time.Time, snaps map[string]string) error {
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
	if err := writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), restoreState{Time: at, Snapshots: snaps}); err != nil {
		return err
	}
	var saved plan.Saved
	if b, err := os.ReadFile(filepath.Join(old, "plan.json")); err == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			return err
		}
	}
	answers := map[string]string{"start.val": startRestore}
	for k, v := range saved.Answers {
		// Värdarna och deras nätverkskort är nya.
		if strings.HasPrefix(k, "vard.") || strings.HasSuffix(k, "vard") || k == "natverk.lan" || k == "natverk.wan" || strings.HasPrefix(k, "start.") {
			continue
		}
		answers[k] = v
	}
	return plan.FileStore{Path: filepath.Join(env.StateDir, "plan.json")}.Save(plan.Saved{
		Steps:   map[string]plan.Status{},
		Answers: answers,
	})
}

// restoreBeforeDeploy läser tillbaka en arbetslasts /data innan den startar,
// när hela företaget återställs. Postgres läses tillbaka efteråt
// (restoreAfterDeploy), eftersom psql behöver en databas som kör.
func (env *Env) restoreBeforeDeploy(ctx context.Context, sc *plan.StepContext, s *site, w agentapi.Workload) error {
	if !w.Data || vardbackup.MethodFor(w.Name) == agentapi.BackupPgDump {
		return nil
	}
	return env.restoreWorkload(ctx, sc, s, w.Name)
}

func (env *Env) restoreAfterDeploy(ctx context.Context, sc *plan.StepContext, s *site, w agentapi.Workload) error {
	if !w.Data || vardbackup.MethodFor(w.Name) != agentapi.BackupPgDump {
		return nil
	}
	// Databasen tar en stund att starta första gången.
	return waitFor(ctx, 3*time.Minute, func() error { return env.restoreWorkload(ctx, sc, s, w.Name) })
}

func (env *Env) restoreWorkload(ctx context.Context, sc *plan.StepContext, s *site, name string) error {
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
	sc.Progress(0.3, "läser tillbaka "+name+" från backupen")
	res, err := s.Client.Restore(ctx, agentapi.RestoreRequest{
		BackupRequest: agentapi.BackupRequest{Repository: "rest:" + url + "/" + backuplager.RepoName + "/", Password: pw,
			CA: string(pki.EncodeCert(env.Hosts.CA().Cert)), Cert: string(pki.EncodeCert(cli.Leaf)), Key: string(keyPEM)},
		Workload: name, Snapshot: id,
	})
	if err != nil {
		return fmt.Errorf("återställ %s: %w", name, err)
	}
	sc.Log.Info("återställd från backup", "arbetslast", name, "ogonblicksbild", id, "mal", res.Target)
	st.Done[name] = true
	return writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), st)
}

// restoreServer delar ut backupdisken i dirigenten till värdarna, med
// dirigentens CA, så länge återställningen pågår.
func (env *Env) restoreServer(s *site) (string, error) {
	env.restoring.mu.Lock()
	defer env.restoring.mu.Unlock()
	if env.restoring.url != "" {
		return env.restoring.url, nil
	}
	// Dirigentens adress mot värden.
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
	l, err := backuplager.New(restoreDiskDir, names, nil)
	if err != nil {
		return "", err
	}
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
