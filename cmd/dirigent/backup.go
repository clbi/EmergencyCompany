package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/backuplager"
)

// backupDiskHostDir är där värden monterar backupdisken (etiketten
// EC-BACKUP-<n>), se image/mkosi.extra och ADR 0014.
const backupDiskHostDir = "/run/emergencycompany/backupdisk"

func backupSteps(env *Env) []plan.Step {
	return []plan.Step{
		{ID: "backuplager", Title: "Backuplager", DependsOn: []string{"socd"}, Run: env.backuplagerStep},
	}
}

// backupClients är klientcertifikaten som får skicka backuper: dirigenten
// och varje värd, med samma namn som deras certifikat för socd.
func (env *Env) backupClients() []string {
	c := []string{"dirigent"}
	for _, h := range env.Hosts.List() {
		c = append(c, h.Name)
	}
	return c
}

// backuplagerStep driftsätter backuplagret på backup.<domän> (ADR 0014).
// Backupvärden är routervärden, där alla tjänster körs; backupdisken sätts
// i den.
func (env *Env) backuplagerStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	caPEM, pool, err := env.companyCA()
	if err != nil {
		return err
	}
	ip := s.svc("backup")
	crt, key, err := env.companyCert(ctx, s, "backuplager", s.name("backup"), ip)
	if err != nil {
		return err
	}
	cfg := backuplager.Config{Listen: net.JoinHostPort(ip, "443"), Clients: env.backupClients()}
	sc.Progress(0.2, "startar backuplagret på "+ip)
	if err := env.deployOnly(ctx, sc, s, agentapi.Workload{
		Name: "backuplager", Service: "backuplager", HostNetwork: true,
		Files:   map[string]string{"config.json": mustJSON(cfg), "tls.crt": crt, "tls.key": key, "ca.crt": string(caPEM)},
		Volumes: []agentapi.Volume{{Host: backupDiskHostDir, Container: backuplager.DiskDir, Propagation: "rslave"}},
	}); err != nil {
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
		RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: s.name("backup"), MinVersion: tls.VersionTLS12}}}
	sc.Progress(0.7, "väntar på att backuplagret svarar på "+ip)
	var st backuplager.Status
	if err := waitFor(ctx, 2*time.Minute, func() error {
		res, err := hc.Get("https://" + net.JoinHostPort(ip, "443") + "/v1/status")
		if err != nil {
			return err
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("svarade %s", res.Status)
		}
		return json.NewDecoder(res.Body).Decode(&st)
	}); err != nil {
		return fmt.Errorf("backuplagret svarar inte på %s: %w", ip, err)
	}
	disk := "Ingen backupdisk sitter i ännu; förbered en under Backup."
	if st.Disk != "" {
		disk = "Backupdisken " + st.Disk + " sitter i."
	}
	sc.Progress(1, fmt.Sprintf("Backuplagret är igång på %s (%s), på %s. Det tar bara emot nya backuper och kan inte radera dem. %s",
		s.name("backup"), ip, s.Host, disk))
	return nil
}
