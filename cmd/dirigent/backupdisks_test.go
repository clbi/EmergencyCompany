package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/hosts/hoststest"
	"github.com/clbi/emergencycompany/internal/hostagent"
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
	hoststest.Pair(t, reg, "vard1", &logRuntime{}, func() agentapi.HostInfo { return agentapi.HostInfo{Hostname: "vard1"} }, hostagent.WithDisks(run))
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
		`{"device":"/dev/sda"}`:                      "confirm",
		`{"device":"/dev/sda","confirm":"/dev/sda"}`: "not deployed",
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/backup/diskar", strings.NewReader(body)))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "wipefs") || strings.HasPrefix(c, "mkfs") {
			t.Fatalf("the disk was erased: %v", calls)
		}
	}
}
