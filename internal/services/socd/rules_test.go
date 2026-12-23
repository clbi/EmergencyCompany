package socd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/pki"
)

func TestInstallRules(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, RulesDir, "gammal.yml")
	own := filepath.Join(dir, "own.yml")
	_ = os.MkdirAll(filepath.Dir(stale), 0o750)
	_ = os.WriteFile(stale, []byte("id: gammal"), 0o640)
	_ = os.WriteFile(own, []byte("id: own"), 0o640)
	if err := InstallRules(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("an old base rule remained")
	}
	if _, err := os.Stat(own); err != nil {
		t.Fatal("own rule was removed")
	}
	if _, err := os.Stat(filepath.Join(dir, RulesDir, "inloggning.yml")); err != nil {
		t.Fatal(err)
	}
}

// TestRulesWithRealSocd sends log lines as the services write them to a
// real socd with the base rules and checks which alerts come.
// Requires EC_SOCD_BIN (make socd).
func TestRulesWithRealSocd(t *testing.T) {
	bin := os.Getenv("EC_SOCD_BIN")
	if bin == "" {
		t.Skip("EC_SOCD_BIN is not set")
	}
	dir := t.TempDir()
	if err := InstallRules(filepath.Join(dir, "rules")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "rules", "check", "-rules", filepath.Join(dir, "rules")).CombinedOutput(); err != nil {
		t.Fatalf("the rules are invalid: %v\n%s", err, out)
	}

	ca, _ := pki.NewCA("Test CA")
	srv, _ := ca.IssueKeyPair("soc", pki.Server, []string{"soc.exempel.se"}, time.Hour)
	cli, _ := ca.IssueKeyPair("vm", pki.Client, nil, time.Hour)
	write := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	key := func(c any) []byte { b, _ := pki.EncodeKey(c.(*ecdsa.PrivateKey)); return b }
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	data := filepath.Join(dir, "data")
	cmd := exec.Command(bin, "serve", "-data", data, "-tls", addr, "-web", "", "-rules", filepath.Join(dir, "rules"),
		"-cert", write("tls.crt", pki.EncodeCert(srv.Leaf)), "-key", write("tls.key", key(srv.PrivateKey)),
		"-client-ca", write("ca.crt", pki.EncodeCert(ca.Cert)), "-ha-webhook-file", filepath.Join(dir, "ha"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	exp, _ := logging.NewExporter(t.TempDir(), "vardagent")
	exp.SetHostname("vm")
	defer exp.Close()
	_ = exp.Configure(logging.Settings{Address: addr, ServerName: "soc.exempel.se", CA: string(pki.EncodeCert(ca.Cert)),
		Cert: string(pki.EncodeCert(cli.Leaf)), Key: string(key(cli.PrivateKey))})
	rec := func(app, level, msg string, attrs map[string]any) {
		r := logging.Record{Time: time.Now(), App: app, Level: level, Msg: msg, Attrs: attrs}
		if c, ok := strings.CutPrefix(app, "ec-"); ok {
			r.Host = c // as internal/logfwd sends containers
		}
		if err := exp.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		rec("ec-idp", "WARN", "failed sign-in", map[string]any{"user": "anna", "app": "mattermost", "component": "idp"})
		rec("dirigent", "WARN", "wrong sign-in code for the GUI", map[string]any{"from": "10.20.0.100:5555", "component": "dirigent"})
		rec("sshd", "INFO", "Failed password for root from 203.0.113.9 port 4242 ssh2", nil)
	}
	for i := range 10 {
		// A file server on an older version still logs in Swedish.
		rec("ec-filserver", "WARN", "misslyckad inloggning", map[string]any{"uid": "frida", "klient": "10.20.0.101", "orsak": "NT_STATUS_WRONG_PASSWORD", "component": "filserver"})
		rec("ec-filserver", "INFO", "file renamed", map[string]any{"uid": "gustav", "client": "10.20.0.102", "share": "ekonomi",
			"path": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx", i), "component": "filserver"})
	}
	for i := range 200 {
		rec("ec-filserver", "INFO", "file renamed", map[string]any{"uid": "hanna", "client": "10.20.0.103", "share": "ekonomi",
			"path": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx", i), "new_path": fmt.Sprintf("/data/utdelningar/ekonomi/%d.xlsx.locked", i), "component": "filserver"})
	}
	rec("ec-idp", "INFO", "signed in with password", map[string]any{"user": "david", "app": "valv", "component": "idp"})
	rec("ec-ldap", "INFO", "added to group", map[string]any{"group": "admins", "uid": "bertil", "by": "dirigent", "component": "ldap"})
	rec("ec-ldap", "INFO", "added to group", map[string]any{"group": "ekonomi", "uid": "cecilia", "by": "dirigent", "component": "ldap"})
	rec("ec-valv", "WARN", "vault denied access", map[string]any{"client": "vpn", "path": "tjanster/ldap/idp", "write": false, "component": "vault"})
	rec("ec-valv", "WARN", "service password shown", map[string]any{"user": "bertil", "entry": "tjanster/windows-administrator", "component": "vault"})
	rec("ec-vpn", "INFO", "VPN device created", map[string]any{"user": "anna", "device": "Anna's laptop", "address": "10.99.0.2", "component": "vpn"})
	rec("ec-idp", "ERROR", "passkey counter went backwards, possible copy", map[string]any{"user": "erik", "component": "idp"})
	rec("ec-ldap", "WARN", "failed sign-in for service account", map[string]any{"name": "uid=idp,ou=services,dc=exempel,dc=se", "component": "ldap"})
	rec("vardagent", "ERROR", "backup failed", map[string]any{"workload": "ldap", "error": "the store is missing", "component": "vardagent"})
	rec("vardagent", "INFO", "backup done", map[string]any{"workload": "idp", "files_changed": 4, "bytes": 1024, "component": "vardagent"})
	rec("dirigent", "ERROR", "no successful backup", map[string]any{"workload": "valv", "host": "vard1", "last": "never", "component": "dirigent"})
	rec("dirigent", "ERROR", "no successful backup", map[string]any{"workload": "vpn", "host": "vard1", "last": "never", "component": "dirigent"})
	rec("dirigent", "ERROR", "unusually many changed files in backup", map[string]any{"workload": "filserver", "host": "vard1", "files_changed": 40000, "normal": 300, "component": "dirigent"})
	rec("dirigent", "WARN", "the same backup disk has been in for a long time", map[string]any{"disk": "EC-BACKUP-1", "days": 15, "component": "dirigent"})
	rec("ec-backuplager", "ERROR", "denied deletion of backup", map[string]any{"client": "vard1", "path": "/data/keys/abc", "component": "backuplager"})
	rec("ec-backuplager", "WARN", "no backup disk", map[string]any{"component": "backuplager"})
	rec("ec-backuplager", "INFO", "backup disk inserted", map[string]any{"disk": "EC-BACKUP-2", "component": "backuplager"})
	rec("dirigent", "WARN", "no security update", map[string]any{"host": "vard2", "last": "2026-12-15 04:12", "component": "dirigent"})
	rec("dirigent", "ERROR", "restart failed", map[string]any{"host": "router", "error": "the host did not answer within 15m0s after the restart", "component": "dirigent"})
	rec("dirigent", "ERROR", "update failed", map[string]any{"host": "router", "workload": "chatt", "error": "the service is not running: exited", "component": "dirigent"})
	rec("dirigent", "INFO", "environment changed on the git server", map[string]any{"by": "eva", "commit": "abcdef012345", "change": "Add bo", "component": "dirigent"})
	rec("dirigent", "ERROR", "the change in the GUI collided with a change on the git server", map[string]any{"commit": "abcdef012345", "change": "x", "by": "anna", "component": "dirigent"})
	rec("dirigent", "WARN", "deviation", map[string]any{"check": "firewall", "id": "brandvaggen/router", "description": "The firewall on router has been changed past the conductor", "component": "dirigent"})
	rec("dirigent", "ERROR", "reconciliation failed", map[string]any{"commit": "0123456789ab", "error": "foretag.doman cannot be changed", "component": "dirigent"})
	rec("dirigent", "ERROR", "company.yaml on the USB stick could not be read in", map[string]any{"error": "invalid file", "component": "dirigent"})
	rec("dirigent", "ERROR", "no collected package has arrived", map[string]any{"since": "2026-12-15T02:00:00Z", "component": "dirigent"})
	for range 3 {
		rec("ec-backuplager", "WARN", "denied client", map[string]any{"from": "10.20.0.66:4444", "component": "backuplager"})
	}
	for range 5 {
		rec("ec-waf", "WARN", "request blocked", map[string]any{"app": "wiki", "event": "abc", "client": "10.20.0.77", "method": "GET", "path": "/",
			"score": 35, "would_block": false, "core_rules": []int{942100}, "fields": []string{"ARGS:q"}})
	}
	rec("ec-waf", "WARN", "request blocked", map[string]any{"app": "wiki", "client": "10.20.0.78", "path": "/"})
	rec("ec-waf", "WARN", "admin request refused", map[string]any{"reason": "unauthorized", "remote": "10.20.0.79:4444"})
	rec("ec-waf", "WARN", "the scanner found something that should probably not be reachable", map[string]any{"kind": "exposed_file", "app": "wiki", "path": "/.env"})
	// socd needs a while to start.
	for i := 0; ; i++ {
		err := exp.Flush(context.Background())
		if err == nil {
			break
		}
		if i == 100 {
			t.Fatalf("%v\n%s", err, out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	want := []string{
		"Many failed sign-ins for anna",
		"Many wrong sign-in codes for the conductor",
		"SSH brute force against vm from 203.0.113.9",
		"bertil has become an administrator",
		"The vault denied vpn access to tjanster/ldap/idp",
		"bertil viewed the service password tjanster/windows-administrator",
		`anna added the VPN device "Anna's laptop"`,
		"The passkey for erik may have been copied",
		"Wrong password for the service account uid=idp,ou=services,dc=exempel,dc=se",
		"Many failed sign-ins on the file server for frida",
		"hanna is renaming or deleting very many files on the file server",
		"The backup of ldap on vm failed",
		"No successful backup of valv on vard1 in the last day",
		"No successful backup of vpn on vard1 in the last day",
		"The backup of filserver has unusually many changed files",
		"The backup disk EC-BACKUP-1 has not been swapped in over two weeks",
		"Someone tried to delete or overwrite backup",
		"No backup disk is inserted in the backup host",
		"The backup disk EC-BACKUP-2 was inserted",
		"The backup store denied an unknown client",
		"vard2 has not had security updates in three days",
		"The restart of router in the maintenance window failed",
		"The update of chatt on router failed",
		"The reconciliation against company.yaml (0123456789ab) failed",
		"eva changed the environment on the git server (abcdef012345)",
		"A change in the conductor's GUI collided with a change on the git server",
		"Deviation from company.yaml: brandvaggen/router",
		"company.yaml on the USB stick could not be read in",
		"The scheduled collection does not reach the receiver",
		"The web application firewall is stopping many requests from 10.20.0.77",
		"10.20.0.79 was refused by the web application firewall's admin API",
		"wiki shows something that should probably not be reachable: /.env",
	}
	var alerts string
	deadline := time.Now().Add(15 * time.Second)
	for {
		o, _ := exec.Command(bin, "alerts", "-data", data, "-status", "all", "-since", "1h").CombinedOutput()
		alerts = string(o)
		missing := 0
		for _, w := range want {
			if !strings.Contains(alerts, w) {
				missing++
			}
		}
		if missing == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("alerts missing:\n%s\nsocd:\n%s", alerts, out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, bad := range []string{"cecilia", "david", "gustav", "10.20.0.78", "Password spray", "idp on", "The backup of idp"} {
		if strings.Contains(alerts, bad) {
			t.Errorf("alerts that should not come (%s):\n%s", bad, alerts)
		}
	}
	t.Log("\n" + alerts)
}
