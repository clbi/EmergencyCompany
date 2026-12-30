package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/backupstore"
)

// backupDiskHostDir is where the host mounts the backup disk (the label
// EC-BACKUP-<n>), see image/mkosi.extra and ADR 0014.
const backupDiskHostDir = "/run/emergencycompany/backupdisk"

func backupSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "backupnyckel", Title: "Backup: recovery key", DependsOn: []string{"vault"}, Run: env.backupKeyStep},
		{ID: "backupstore", Title: "Backup store", DependsOn: []string{"socd", "backupnyckel"}, Run: env.backupStoreStep},
	}
}

// backupClients are the client certificates that may send backups: the
// conductor and every host, with the same name as their certificate for socd.
func (env *Env) backupClients() []string {
	c := []string{"dirigent"}
	for _, h := range env.Hosts.List() {
		c = append(c, h.Name)
	}
	return c
}

// backupStoreStep deploys the backup store on backup.<domain> (ADR 0014).
// The backup host is the router host, where all services run; the backup
// disk is inserted in it.
func (env *Env) backupStoreStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	_, pool, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.Svc(conductor.SvcBackup)
	pw, err := env.backupPassword()
	if err != nil {
		return err
	}
	cfg := backupstore.Config{Listen: net.JoinHostPort(ip, "443"), Clients: env.backupClients()}
	files := map[string]string{"restic-password": pw + "\n"}
	cloud, err := env.askBackupCloud(ctx, sc)
	if err != nil {
		return err
	}
	if cloud != nil {
		cfg.Cloud = &cloud.Cloud
		files["s3-access-key"], files["s3-secret-key"] = cloud.AccessKey+"\n", cloud.SecretKey+"\n"
	}
	files["config.json"] = conductor.MustJSON(cfg)
	sc.Progress(0.2, "starting the backup store on "+ip)
	w := agentapi.Workload{
		Name: "backupstore", Service: "backupstore", HostNetwork: true, Inbound: &agentapi.Inbound{Ports: agentapi.TCP(443)},
		Files:   files,
		Volumes: []agentapi.Volume{{Host: backupDiskHostDir, Container: backupstore.DiskDir, Propagation: "rslave"}},
	}
	if _, err := env.deployService(ctx, sc, s, conductor.Service{Name: conductor.SvcBackup, What: "the backup store", CertName: "backupstore", CA: conductor.CompanyCA, Workload: w}); err != nil {
		return err
	}
	// Saved (0600, like the secrets) so the backup store can let in hosts paired
	// later without the step running again.
	if err := writeSecretJSON(filepath.Join(env.StateDir, backupStoreWorkloadFile), w); err != nil {
		return err
	}
	cc, ck, err := env.companyClientCert(ctx, s, "socd.klient.dirigent", "dirigent")
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair([]byte(cc), []byte(ck))
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: s.Name(conductor.SvcBackup), MinVersion: tls.VersionTLS12}}}
	sc.Progress(0.7, "waiting for the backup store to respond on "+ip)
	var st backupstore.Status
	if err := waitFor(ctx, 2*time.Minute, func() error {
		res, err := hc.Get("https://" + net.JoinHostPort(ip, "443") + "/v1/status")
		if err != nil {
			return err
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("answered %s", res.Status)
		}
		return json.NewDecoder(res.Body).Decode(&st)
	}); err != nil {
		return fmt.Errorf("the backup store is not responding on %s: %w", ip, err)
	}
	if err := writeJSONFile(filepath.Join(env.StateDir, backupStoreFile), backupStoreConn{
		URL: "https://" + net.JoinHostPort(ip, "443"), ServerName: s.Name(conductor.SvcBackup)}); err != nil {
		return err
	}
	if cloud != nil && env.Backup != nil {
		if err := env.Backup.SetCloud(cloud.Bucket); err != nil {
			return err
		}
	}
	if env.Backup != nil {
		applyStoreStatus(env.Backup, st)
		plan, _ := env.backupPlan(ctx, sc.Log)
		if err := env.Backup.Enable(defaultBackupTime, plan); err != nil {
			return err
		}
	}
	disk := "No backup disk is plugged in yet; prepare one under Backup."
	if st.Disk != "" {
		disk = "The backup disk " + st.Disk + " is plugged in."
	}
	moln := ""
	if cloud != nil {
		moln = " The backups are copied every night at 05:00 to the bucket " + cloud.Bucket + "."
	}
	sc.Progress(1, fmt.Sprintf("The backup store is running at %s (%s), on %s. It only accepts new backups and cannot delete them; it prunes old backups itself and tests a restore every Sunday.%s %s",
		s.Name(conductor.SvcBackup), ip, s.Host, moln, disk))
	return nil
}

const (
	backupCloudYes = "Yes, to an S3 bucket with Object Lock"
	// backupStoreFile is how the conductor reaches the backup store after a restart.
	backupStoreFile = "backuplager.json"
)

type backupStoreConn struct {
	URL        string `json:"url"`
	ServerName string `json:"serverName"`
}

// backupCloud is the cloud copy with the keys.
type backupCloud struct {
	backupstore.Cloud
	AccessKey, SecretKey string
}

// askBackupCloud asks about the cloud copy (option). The keys are saved among
// the secrets, not among the answers.
func (env *Env) askBackupCloud(ctx context.Context, sc *plan.StepContext) (*backupCloud, error) {
	val, err := sc.Ask(ctx, plan.Question{
		ID:      "backup.cloud",
		Prompt:  "Should the backups also be copied to the cloud?",
		Help:    "The backup disks are enough if they are swapped every week. A copy in an S3 bucket with Object Lock (compliance mode, at least 30 days) cannot be deleted even by whoever has the keys. You create the bucket yourselves at any provider, with Object Lock turned on when it is created.",
		Choices: []string{"No", backupCloudYes},
	})
	if err != nil || val != backupCloudYes {
		return nil, err
	}
	hink, err := sc.Ask(ctx, plan.Question{
		ID:       "backup.cloud.bucket",
		Prompt:   "The bucket's address",
		Help:     "The provider's S3 address and the bucket's name, for example s3.eu-north-1.amazonaws.com/example-backup.",
		Validate: func(v string) error { _, err := normalizeBucket(v); return err },
	})
	if err != nil {
		return nil, err
	}
	hink, _ = normalizeBucket(hink)
	keys := map[string]string{"backup.s3.nyckel": "The access key id", "backup.s3.hemlighet": "The secret access key"}
	for _, id := range []string{"backup.s3.nyckel", "backup.s3.hemlighet"} {
		if env.Secrets.value(id) != "" {
			continue
		}
		v, err := sc.Ask(ctx, plan.Question{ID: id, Prompt: keys[id], Secret: true,
			Help: "The key only needs to read and write in the bucket."})
		if err != nil {
			return nil, err
		}
		if _, err := env.Secrets.get(id, func() (string, error) { return strings.TrimSpace(v), nil }); err != nil {
			return nil, err
		}
	}
	bucket := hink[strings.LastIndex(hink, "/")+1:]
	return &backupCloud{
		Cloud:     backupstore.Cloud{Repo: cloudRepo(hink), Bucket: bucket},
		AccessKey: env.Secrets.value("backup.s3.nyckel"), SecretKey: env.Secrets.value("backup.s3.hemlighet"),
	}, nil
}

// normalizeBucket gives the bucket's address without https:// and a trailing
// slash, for example s3.eu-north-1.amazonaws.com/foretaget-backup.
func normalizeBucket(v string) (string, error) {
	v = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(v), "https://"), "/")
	if i := strings.Index(v, "/"); i <= 0 || i == len(v)-1 {
		return "", errors.New("enter the address and bucket, for example s3.eu-north-1.amazonaws.com/example-backup")
	}
	return v, nil
}

// cloudRepo is the cloud copy's restic repository in the bucket. Replaced in the tests.
var cloudRepo = func(hink string) string { return "s3:https://" + hink + "/" + backupstore.RepoName }

// applyStoreStatus carries the backup store's state over to the Backup page.
func applyStoreStatus(bs *backupstatus.Store, st backupstore.Status) {
	if st.Disk != "" {
		_ = bs.DiskInserted(st.Disk, st.Since)
		_ = bs.DiskUsage(st.Size, st.Free)
	} else {
		_ = bs.DiskRemoved(time.Time{})
	}
	cur := bs.Get()
	if r := st.RestoreTest; r != nil && (cur.RestoreTest == nil || r.Time.After(cur.RestoreTest.Time)) {
		_ = bs.RecordRestoreTest(backupstatus.Result{Time: r.Time, OK: r.OK, Error: r.Error})
	}
	if r := st.Cloud; r != nil && (cur.Cloud == nil || r.Time.After(cur.Cloud.Last.Time)) {
		_ = bs.RecordCloud(backupstatus.Result{Time: r.Time, OK: r.OK, Error: r.Error})
	}
}

// watchBackupStore fetches the backup store's state every five minutes, so
// the Backup page shows the disk, the cloud copy and the restore test.
func (env *Env) watchBackupStore(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var conn backupStoreConn
		b, err := os.ReadFile(filepath.Join(env.StateDir, backupStoreFile))
		if err != nil || json.Unmarshal(b, &conn) != nil || env.Backup == nil {
			continue
		}
		st, err := env.storeStatus(conn)
		if err != nil {
			continue
		}
		applyStoreStatus(env.Backup, st)
	}
}

func (env *Env) storeStatus(conn backupStoreConn) (backupstore.Status, error) {
	var st backupstore.Status
	_, pool, err := env.companyCA()
	if err != nil {
		return st, err
	}
	cc, ck := env.Secrets.value("socd.klient.dirigent.crt"), env.Secrets.value("socd.klient.dirigent.key")
	cert, err := tls.X509KeyPair([]byte(cc), []byte(ck))
	if err != nil {
		return st, err
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: conn.ServerName, MinVersion: tls.VersionTLS12}}}
	res, err := hc.Get(conn.URL + "/v1/status")
	if err != nil {
		return st, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return st, fmt.Errorf("the backup store answered %s", res.Status)
	}
	err = json.NewDecoder(res.Body).Decode(&st)
	return st, err
}

// backupStoreWorkloadFile is the backup store's latest workload.
const backupStoreWorkloadFile = "backuplager-arbetslast.json"

func writeSecretJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// admitBackupHost lets a newly paired host into the backup store: the client
// list is rebuilt and the backup store is restarted with it.
func (env *Env) admitBackupHost(ctx context.Context, s *conductor.Site) error {
	raw, err := os.ReadFile(filepath.Join(env.StateDir, backupStoreWorkloadFile))
	if err != nil {
		return err
	}
	var w agentapi.Workload
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}
	var cfg backupstore.Config
	if err := json.Unmarshal([]byte(w.Files["config.json"]), &cfg); err != nil {
		return err
	}
	clients := env.backupClients()
	if slices.Equal(cfg.Clients, clients) {
		return nil
	}
	cfg.Clients = clients
	w.Files["config.json"] = conductor.MustJSON(cfg)
	w.Kind = agentapi.Container
	if _, err := s.Client.Apply(ctx, w); err != nil {
		return err
	}
	return writeSecretJSON(filepath.Join(env.StateDir, backupStoreWorkloadFile), w)
}

// writeJSONFile writes v as JSON to path.
func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
