package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/pki"
	"github.com/clbi/emergencycompany/internal/vardagent"
)

const testLsblk = `{"blockdevices":[
 {"name":"sda","path":"/dev/sda","size":2000000000000,"model":"Elements","label":null,"type":"disk","tran":"usb","mountpoint":null}]}`

func TestBackupDisksAPI(t *testing.T) {
	reg, err := hosts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "lsblk" {
			return []byte(testLsblk), nil
		}
		return nil, nil
	}
	cert, _ := reg.CA().IssueKeyPair("vard1", pki.Server, []string{"127.0.0.1"}, time.Hour)
	srv := httptest.NewUnstartedServer(vardagent.Handler(&logRuntime{}, func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: "vard1"} }, nil,
		vardagent.WithDisks(run)))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: reg.CA().Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	if err := reg.Add("vard1", host, p, "fp"); err != nil {
		t.Fatal(err)
	}
	env := &Env{Hosts: reg, StateDir: t.TempDir()}
	h := env.backupDisksAPI()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/backup/diskar", nil))
	var v struct {
		Host  string
		Disks []agentapi.Disk
		Next  string
		Lager bool
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if v.Host != "vard1" || len(v.Disks) != 1 || v.Disks[0].Device != "/dev/sda" || v.Next != "EC-BACKUP-1" || v.Lager {
		t.Fatalf("%+v", v)
	}

	for body, want := range map[string]string{
		`{"device":"/dev/sda"}`:                      "bekräfta",
		`{"device":"/dev/sda","confirm":"/dev/sda"}`: "inte driftsatt",
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/backup/diskar", strings.NewReader(body)))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "wipefs") || strings.HasPrefix(c, "mkfs") {
			t.Fatalf("disken raderades: %v", calls)
		}
	}
}
