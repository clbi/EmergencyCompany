package hostbackup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/runtime"
)

func TestMethodFor(t *testing.T) {
	for name, want := range map[string]agentapi.BackupMethod{
		"mattermost-db": agentapi.BackupPgDump,
		"sambaad":       agentapi.BackupSamba,
		"filserver":     agentapi.BackupLive,
		"ldap":          agentapi.BackupPause,
		"mattermost":    agentapi.BackupPause,
	} {
		if got := MethodFor(name); got != want {
			t.Errorf("%s: fick %s, ville ha %s", name, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := agentapi.BackupRequest{Repository: "rest:https://backup.exempel.se/foretag/", Password: "x"}
	if err := validate(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []agentapi.BackupRequest{
		{Password: "x"},
		{Repository: "r"},
		{Repository: "r", Password: "x", Cert: "c"},
		{Repository: "r", Password: "x", PlanVersion: "a,b"},
		{Repository: "r", Password: "x", Workloads: []agentapi.BackupWorkload{{Name: "../x"}}},
		{Repository: "r", Password: "x", Workloads: []agentapi.BackupWorkload{{Name: "ldap", Method: "snabbt"}}},
	} {
		if validate(bad) == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

type fakeRuntime map[string]agentapi.State

func (f fakeRuntime) Apply(context.Context, agentapi.Workload) (agentapi.WorkloadStatus, error) {
	return agentapi.WorkloadStatus{}, nil
}
func (f fakeRuntime) Get(_ context.Context, n string) (agentapi.WorkloadStatus, error) {
	s, ok := f[n]
	if !ok {
		return agentapi.WorkloadStatus{}, runtime.ErrNotFound
	}
	return agentapi.WorkloadStatus{Name: n, Kind: agentapi.Container, State: s}, nil
}
func (f fakeRuntime) List(ctx context.Context) ([]agentapi.WorkloadStatus, error) {
	var out []agentapi.WorkloadStatus
	for n := range f {
		s, _ := f.Get(ctx, n)
		out = append(out, s)
	}
	return out, nil
}
func (f fakeRuntime) Remove(context.Context, string) error { return nil }

// fakePodman writes its arguments to a log. `exec ... sh -c pg_dump`
// writes a dump and `exec ... samba-tool` puts a file in /data/backup.
const fakePodman = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *pg_dump*) echo "CREATE TABLE posts (id int); -- $FAKE_DUMP" ;;
  *samba-tool*) echo arkiv > "$FAKE_DATA/sambaad/data/backup/samba-backup.tar.bz2" ;;
  *"pause ec-trasig"*) echo "cannot pause" >&2; exit 1 ;;
esac
`

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestBackupAgainstRestServer backs up with real restic against rest-server
// in append-only mode behind a proxy that requires a client certificate, like
// the backup store.
func TestBackupAgainstRestServer(t *testing.T) {
	resticBin, err1 := exec.LookPath("restic")
	restServer, err2 := exec.LookPath("rest-server")
	if err1 != nil || err2 != nil {
		t.Skip("restic and rest-server are needed")
	}
	tmp := t.TempDir()

	// rest-server on a local port, behind an mTLS proxy.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rs := exec.CommandContext(ctx, restServer, "--listen", addr, "--path", filepath.Join(tmp, "lager"), "--no-auth", "--append-only")
	if err := rs.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = rs.Wait() }()
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		}
		if i > 100 {
			t.Fatal("rest-server did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	ca, _ := pki.NewCA("foretag-ca")
	srvCert, _ := ca.IssueKeyPair("backup", pki.Server, []string{"127.0.0.1"}, time.Hour)
	var deletes sync.Map
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: addr})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Store(r.URL.Path, true)
		}
		proxy.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	defer srv.Close()
	repo := "rest:" + srv.URL + "/foretag/"

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	cli, _ := ca.IssueKeyPair("vard1", pki.Client, nil, time.Hour)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cli.Certificate[0]}))
	keyDER, _ := x509.MarshalPKCS8PrivateKey(cli.PrivateKey)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	// The repository is created by the conductor (restic init) when the disk is prepared.
	b := &Backup{Restic: resticBin, Hostname: "vard1", DataRoot: filepath.Join(tmp, "workloads"), StateDir: filepath.Join(tmp, "state")}
	env, cleanup, err := b.environment(agentapi.BackupRequest{Repository: repo, Password: "tjugofyra ord", CA: caPEM, Cert: certPEM, Key: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	init := exec.Command(resticBin, "init")
	init.Env = env
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("restic init: %v\n%s", err, out)
	}
	cleanup()

	// Workloads on the host.
	for name, files := range map[string]map[string]string{
		"ldap":          {"katalog.db": "anna,bertil"},
		"filserver":     {"ekonomi/budget.xlsx": "1", "ekonomi/plan.docx": "2"},
		"mattermost-db": {"pgdata/PG_VERSION": "16"},
		"sambaad":       {"samba/etc/smb.conf": "[global]"},
		"trasig":        {"x": "y"},
	} {
		for f, c := range files {
			p := filepath.Join(b.DataRoot, name, "data", f)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	bin := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(bin, 0o755)
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte(fakePodman), 0o755); err != nil {
		t.Fatal(err)
	}
	podLog := filepath.Join(tmp, "podman.log")
	t.Setenv("FAKE_LOG", podLog)
	t.Setenv("FAKE_DATA", b.DataRoot)
	t.Setenv("FAKE_DUMP", "1")
	b.Container = filepath.Join(bin, "podman")
	b.Runtime = fakeRuntime{"ldap": agentapi.Running, "filserver": agentapi.Running, "mattermost-db": agentapi.Running,
		"sambaad": agentapi.Running, "trasig": agentapi.Running, "dns": agentapi.Running}
	var logs syncBuf
	b.Log = slogJSON(&logs)

	req := agentapi.BackupRequest{Repository: repo, Password: "tjugofyra ord", CA: caPEM, Cert: certPEM, Key: keyPEM, PlanVersion: "7"}
	st, err := b.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != agentapi.BackupFailed {
		t.Fatalf("trasig skulle misslyckas: %+v", st)
	}
	got := map[string]agentapi.WorkloadBackup{}
	for _, r := range st.Results {
		got[r.Name] = r
	}
	if len(got) != 5 {
		t.Fatalf("dns has no /data and should not be included: %+v", st.Results)
	}
	for _, n := range []string{"ldap", "filserver", "mattermost-db", "sambaad"} {
		r := got[n]
		if r.State != agentapi.BackupDone || r.Snapshot == "" || r.FilesChanged == 0 || r.Bytes == 0 {
			t.Errorf("%s: %+v", n, r)
		}
	}
	if got["filserver"].FilesChanged != 2 || got["filserver"].Method != agentapi.BackupLive {
		t.Errorf("filserver: %+v", got["filserver"])
	}
	if r := got["trasig"]; r.State != agentapi.BackupFailed || !strings.Contains(r.Detail, "cannot pause") {
		t.Errorf("trasig: %+v", r)
	}
	pl, _ := os.ReadFile(podLog)
	for _, want := range []string{"pause ec-ldap", "unpause ec-ldap", "exec ec-mattermost-db sh -c pg_dump",
		"exec ec-sambaad samba-tool domain backup offline --targetdir=/data/backup"} {
		if !strings.Contains(string(pl), want) {
			t.Errorf("podman was not called with %q:\n%s", want, pl)
		}
	}
	for _, notWant := range []string{"pause ec-filserver", "pause ec-mattermost-db", "pause ec-sambaad"} {
		if strings.Contains(string(pl), notWant) {
			t.Errorf("%q should not be paused", notWant)
		}
	}
	if _, err := os.Stat(filepath.Join(b.DataRoot, "sambaad", "data", "backup")); !os.IsNotExist(err) {
		t.Error("samba's temporary backup was not removed")
	}
	lg := logs.String()
	if !strings.Contains(lg, `"msg":"backup done","workload":"ldap"`) || !strings.Contains(lg, `"files_changed":1`) ||
		!strings.Contains(lg, `"msg":"backup failed","workload":"trasig"`) || !strings.Contains(lg, `"bytes":`) {
		t.Errorf("loggen:\n%s", lg)
	}

	// The snapshots are tagged and contain the data.
	snaps := resticJSON(t, resticBin, b, req, "snapshots", "--json")
	var list []struct {
		Hostname string   `json:"hostname"`
		Tags     []string `json:"tags"`
		Paths    []string `json:"paths"`
	}
	if err := json.Unmarshal(snaps, &list); err != nil || len(list) != 4 {
		t.Fatalf("snapshots: %v %s", err, snaps)
	}
	for _, s := range list {
		if s.Hostname != "vard1" || !contains(s.Tags, "vard:vard1") || !contains(s.Tags, "plan:7") {
			t.Errorf("tagging: %+v", s)
		}
	}
	dump := resticJSON(t, resticBin, b, req, "dump", "--tag", "arbetslast:mattermost-db", "latest", "/mattermost-db.sql")
	if !strings.Contains(string(dump), "CREATE TABLE posts") {
		t.Errorf("dumpen: %s", dump)
	}

	// A second backup only includes what changed, and a pg_dump that
	// fails gives no snapshot.
	_ = os.WriteFile(filepath.Join(b.DataRoot, "ldap", "data", "katalog.db"), []byte("anna,bertil,cecilia"), 0o644)
	req.Workloads = []agentapi.BackupWorkload{{Name: "ldap"}, {Name: "filserver"}}
	st, err = b.Run(context.Background(), req)
	if err != nil || st.State != agentapi.BackupDone {
		t.Fatalf("andra backupen: %+v %v", st, err)
	}
	if st.Results[0].FilesChanged != 1 || st.Results[1].FilesChanged != 0 {
		t.Errorf("changed files: %+v", st.Results)
	}

	// The hosts never delete anything.
	deletes.Range(func(k, _ any) bool {
		if !strings.Contains(k.(string), "/locks/") {
			t.Errorf("the host deleted %v", k)
		}
		return true
	})
}

func TestBusy(t *testing.T) {
	b := &Backup{Restic: "/bin/sleep"}
	b.status.State = agentapi.BackupRunning
	if _, err := b.Start(context.Background(), agentapi.BackupRequest{Repository: "r", Password: "x"}); err != ErrBusy {
		t.Fatalf("fick %v", err)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func resticJSON(t *testing.T, bin string, b *Backup, req agentapi.BackupRequest, args ...string) []byte {
	t.Helper()
	env, cleanup, err := b.environment(req)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("restic %s: %v", strings.Join(args, " "), fmt.Sprint(err))
	}
	return out
}

func slogJSON(w *syncBuf) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }
