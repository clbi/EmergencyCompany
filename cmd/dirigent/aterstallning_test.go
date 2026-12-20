package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/backuplager"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

func TestPickSnapshots(t *testing.T) {
	at := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	s := func(id, w string, h int) resticSnapshot {
		return resticSnapshot{ID: id, Time: at.Add(time.Duration(h) * time.Hour), Tags: []string{"arbetslast:" + w}}
	}
	got := pickSnapshots([]resticSnapshot{
		s("a", "ldap", -24), s("b", "ldap", 0), s("c", "ldap", 24), // c är natten efter
		s("d", "filserver", 1), s("e", "sambaad", 0), s("f", "dirigent", 0),
	}, at)
	if len(got) != 3 || got["ldap"] != "b" || got["filserver"] != "d" || got["sambaad"] != "e" {
		t.Fatalf("%v", got)
	}
}

func TestRestoreWholeCompany(t *testing.T) {
	t.Run("backupdisk", func(t *testing.T) { testRestoreWholeCompany(t, false) })
	t.Run("molnkopia", func(t *testing.T) { testRestoreWholeCompany(t, true) })
}

// testRestoreWholeCompany återställer från backupdisken eller, med cloud,
// från molnkopian (här en katalog i stället för en S3-hink).
func testRestoreWholeCompany(t *testing.T, cloud bool) {
	restic := os.Getenv("EC_RESTIC_BIN")
	if restic == "" {
		var err error
		if restic, err = exec.LookPath("restic"); err != nil {
			t.Skip("restic behövs")
		}
	}
	t.Setenv("PATH", filepath.Dir(restic)+string(os.PathListSeparator)+os.Getenv("PATH"))
	key, _ := newBackupKey()
	tmp := t.TempDir()

	// Den gamla dirigentens tillstånd.
	old := filepath.Join(tmp, "gammal")
	_ = os.MkdirAll(filepath.Join(old, "pki"), 0o755)
	secrets, _ := json.Marshal(map[string]string{"backup.losenord": key, "valv.nyckel": "hemligt"})
	oldPlan, _ := json.Marshal(plan.Saved{Answers: map[string]string{"foretag.namn": "Företaget AB", "foretag.doman": "foretaget.se",
		"natverk.subnat": "10.20.0.0/24", "natverk.lan": "eth1", "vard.val": "gammal-vard", "windows.vmvard": "gammal-vard"}})
	for n, c := range map[string]string{"hemligheter.json": string(secrets), companyCAFile: "CA", "katalog.json": "{}",
		"hosts.json": `{"gammal-vard":{}}`, "plan.json": string(oldPlan), "pki/ca.crt": "dirigent-ca"} {
		if err := os.WriteFile(filepath.Join(old, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Backupdisken med dirigenten och katalogen.
	disk := filepath.Join(tmp, "disk")
	_ = os.MkdirAll(disk, 0o755)
	b, _ := json.Marshal(backuplager.Marker{Label: "EC-BACKUP-2", Prepared: time.Now()})
	_ = os.WriteFile(filepath.Join(disk, backuplager.MarkerFile), b, 0o644)
	ldapData := filepath.Join(tmp, "ldap", "data")
	_ = os.MkdirAll(ldapData, 0o755)
	_ = os.WriteFile(filepath.Join(ldapData, "katalog.db"), []byte("anna"), 0o644)
	restoreDiskDir = disk
	defer func() { restoreDiskDir = backupDiskHostDir }()
	if _, err := localRepo(context.Background(), key, "init"); err != nil {
		t.Fatal(err)
	}
	if _, err := localRepo(context.Background(), key, "backup", "--host", "dirigent", "--tag", "arbetslast:dirigent", old); err != nil {
		t.Fatal(err)
	}
	if _, err := localRepo(context.Background(), key, "backup", "--host", "vard1", "--tag", "arbetslast:ldap", ldapData); err != nil {
		t.Fatal(err)
	}
	filData := filepath.Join(tmp, "filserver", "data")
	_ = os.MkdirAll(filData, 0o755)
	_ = os.WriteFile(filepath.Join(filData, "avtal.pdf"), []byte("avtal"), 0o644)
	if _, err := localRepo(context.Background(), key, "backup", "--host", "vard1", "--tag", "arbetslast:filserver", filData); err != nil {
		t.Fatal(err)
	}

	if cloud {
		// Ingen disk i dirigenten; förrådet nås som molnkopian.
		restoreDiskDir = filepath.Join(tmp, "ingen-disk")
		cloudRepo = func(string) string { return filepath.Join(disk, backuplager.RepoName) }
		defer func() { cloudRepo = func(h string) string { return "s3:https://" + h + "/" + backuplager.RepoName } }()
	}

	// En ny dirigent: första frågan, disken, nyckeln och tidpunkten.
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	restarted := false
	env := &Env{Hosts: reg, StateDir: t.TempDir(), Restart: func() { restarted = true }}
	e, err := plan.New([]plan.Step{{ID: "start", Title: "Start", Run: env.startStep}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, stop := e.Subscribe()
	defer stop()
	go func() {
		for ev := range events {
			q := ev.Step.Question
			if q == nil {
				continue
			}
			switch q.ID {
			case "start.val":
				_ = e.Answer(q.ID, startRestore)
			case "start.kalla":
				if cloud {
					_ = e.Answer(q.ID, startFromCloud)
				} else {
					_ = e.Answer(q.ID, startFromDisk)
				}
			case "start.moln.hink":
				if err := e.Answer(q.ID, "bara-ett-namn"); err == nil {
					t.Error("hink utan adress godtogs")
				}
				_ = e.Answer(q.ID, "https://s3.exempel.se/foretaget-backup/")
			case "start.moln.nyckel", "start.moln.hemlighet":
				_ = e.Answer(q.ID, "nyckel")
			case "start.disk", "start.natet":
				_ = e.Answer(q.ID, q.Choices[0])
			case "start.nyckel":
				if err := e.Answer(q.ID, "fel nyckel"); err == nil {
					t.Error("fel nyckel godtogs")
				}
				_ = e.Answer(q.ID, strings.ToUpper(key))
			case "start.tidpunkt":
				_ = e.Answer(q.ID, q.Choices[0])
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !restarted {
		t.Fatal("dirigenten startades inte om")
	}
	if c, _ := os.ReadFile(filepath.Join(env.StateDir, "hemligheter.json")); !strings.Contains(string(c), key) {
		t.Fatal("hemligheterna lästes inte tillbaka")
	}
	if c, _ := os.ReadFile(filepath.Join(env.StateDir, "pki", "ca.crt")); string(c) != "dirigent-ca" {
		t.Fatal("dirigentens CA lästes inte tillbaka")
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, "hosts.json")); err == nil {
		t.Fatal("de gamla värdarna lästes tillbaka")
	}
	saved, _ := plan.FileStore{Path: filepath.Join(env.StateDir, "plan.json")}.Load()
	if saved.Answers["foretag.namn"] != "Företaget AB" || saved.Answers["natverk.subnat"] != "10.20.0.0/24" || saved.Answers["start.val"] != startRestore {
		t.Fatalf("svar: %v", saved.Answers)
	}
	for _, k := range []string{"natverk.lan", "vard.val", "windows.vmvard"} {
		if _, ok := saved.Answers[k]; ok {
			t.Fatalf("%s följde med: %v", k, saved.Answers)
		}
	}
	st, err := env.loadRestoreState()
	if err != nil || st == nil || st.Snapshots["ldap"] == "" {
		t.Fatalf("återställning: %+v %v", st, err)
	}
	if cloud != (st.Dir == filepath.Join(env.StateDir, cloudCopyDir)) {
		t.Fatalf("förrådet som delas ut: %q", st.Dir)
	}

	// Efter omstarten: katalogen läses tillbaka på värden innan den startar.
	secs, _ := openSecrets(env.StateDir)
	env.Secrets = secs
	fr := &fakeRestorer{}
	cert, _ := reg.CA().IssueKeyPair("vard1", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(vardagent.Handler(&logRuntime{}, func() agentapi.HostInfo { return agentapi.HostInfo{} }, nil, vardagent.WithBackup(fr)))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	h, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	_ = reg.Add("vard1", h, p, "fp")
	c, _ := reg.Client("vard1")
	s := &site{Host: "vard1", HostIP: "127.0.0.1", Client: c}
	e2, _ := plan.New([]plan.Step{{ID: "ldap", Title: "LDAP", Run: func(ctx context.Context, sc *plan.StepContext) error {
		return env.restoreBeforeDeploy(ctx, sc, s, agentapi.Workload{Name: "ldap", Data: true})
	}}}, nil, nil)
	if err := e2.Run(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if env.restoring.server != nil {
			_ = env.restoring.server.Close()
		}
	}()
	g := fr.got
	if g.Workload != "ldap" || g.Snapshot != st.Snapshots["ldap"] || g.Password != key || g.Repository != "rest:https://127.0.0.1:"+restorePort+"/foretag/" {
		t.Fatalf("begäran: %+v", g)
	}
	if st, _ := env.loadRestoreState(); !st.Done["ldap"] {
		t.Fatal("ldap markerades inte som återställd")
	}
	// Värden når backupdisken i dirigenten med certifikatet den fick.
	pair, err := tls.X509KeyPair([]byte(g.Cert), []byte(g.Key))
	if err != nil {
		t.Fatal(err)
	}
	pool := reg.CA().Pool()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	res, err := hc.Get("https://127.0.0.1:" + restorePort + "/foretag/config")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("förrådet via dirigenten: %v %v", res, err)
	}
	_ = res.Body.Close()

	// När den sista tjänsten är återställd tas kopian av molnkopian bort.
	e3, _ := plan.New([]plan.Step{{ID: "filserver", Title: "Filserver", Run: func(ctx context.Context, sc *plan.StepContext) error {
		return env.restoreBeforeDeploy(ctx, sc, s, agentapi.Workload{Name: "filserver", Data: true})
	}}}, nil, nil)
	if err := e3.Run(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(env.StateDir, cloudCopyDir))
	if !os.IsNotExist(err) || cloud != (env.restoring.server == nil) {
		t.Fatalf("kopian av molnkopian: %v, servern kör: %v", err, env.restoring.server != nil)
	}
}

func TestFinishRestoreOnBackup(t *testing.T) {
	env := &Env{StateDir: t.TempDir()}
	dir := filepath.Join(env.StateDir, cloudCopyDir)
	_ = os.MkdirAll(filepath.Join(dir, "foretag"), 0o700)
	_ = writeJSONFile(filepath.Join(env.StateDir, restoreStateFile), restoreState{Snapshots: map[string]string{"ldap": "a"}, Dir: dir})
	_ = os.WriteFile(filepath.Join(env.StateDir, backuplagerFile), []byte("{}"), 0o600)
	r := newBackupRunner(env, nil)
	_ = r.RunOnce(context.Background()) // misslyckas utan nyckel, men städar först
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("kopian ligger kvar")
	}
	if st, _ := env.loadRestoreState(); st == nil || st.Dir != "" {
		t.Fatalf("%+v", st)
	}
}
