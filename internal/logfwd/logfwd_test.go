package logfwd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/logging"
)

func TestParseContainerLine(t *testing.T) {
	r, ok := ParseContainerLine(`2026-12-20T18:10:25.958123456+00:00 {"time":"x","level":"WARN","msg":"failed sign-in","component":"idp","user":"anna"}`)
	if !ok || r.Level != "WARN" || r.Msg != "failed sign-in" || r.Attrs["user"] != "anna" || r.Attrs["time"] != nil {
		t.Fatalf("slog: %+v", r)
	}
	if r.Time.Nanosecond() != 958123456 {
		t.Fatalf("tid: %v", r.Time)
	}
	r, _ = ParseContainerLine(`2026-12-20T18:10:25Z {"timestamp":"2026-12-20 18:10:25.958 Z","level":"error","msg":"Failed","caller":"app/x.go:1"}`)
	if r.Level != "ERROR" || r.Msg != "Failed" {
		t.Fatalf("mattermost: %+v", r)
	}
	r, _ = ParseContainerLine(`2026-12-20T18:10:25Z 2026-12-20 18:10:25.1 UTC [42] FATAL:  password authentication failed for user "mm"`)
	if r.Level != "CRIT" || !strings.Contains(r.Msg, "password authentication failed") {
		t.Fatalf("postgres: %+v", r)
	}
	r, _ = ParseContainerLine(`2026-12-20T18:10:25Z time=2026-12-20T19:22:07.028Z level=WARN msg="rule failed"`)
	if r.Level != "WARN" {
		t.Fatalf("logfmt: %+v", r)
	}
	r, _ = ParseContainerLine(`2026-12-20T18:10:25Z vanlig rad`)
	if r.Level != "INFO" || r.Msg != "vanlig rad" {
		t.Fatalf("text: %+v", r)
	}
	if _, ok := ParseContainerLine("no timestamp"); ok {
		t.Fatal("accepted a line without time")
	}
}

func TestParseJournal(t *testing.T) {
	r, ok := ParseJournal([]byte(`{"MESSAGE":"Failed password for root from 203.0.113.9 port 22 ssh2","PRIORITY":"6","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1766253025000000","_SYSTEMD_UNIT":"ssh.service","_PID":"77"}`), 1)
	if !ok || r.App != "sshd" || r.Level != "INFO" || r.Time.Unix() != 1766253025 || r.Attrs["unit"] != "ssh.service" {
		t.Fatalf("sshd: %+v", r)
	}
	r, ok = ParseJournal([]byte(`{"MESSAGE":[104,101,106],"PRIORITY":"3","_COMM":"kernel"}`), 1)
	if !ok || r.Msg != "hej" || r.Level != "ERROR" || r.App != "kernel" {
		t.Fatalf("binary: %+v", r)
	}
	if _, ok := ParseJournal([]byte(`{"MESSAGE":"x","CONTAINER_NAME":"ec-dns"}`), 1); ok {
		t.Fatal("container entry should be skipped")
	}
	if _, ok := ParseJournal([]byte(`{"MESSAGE":"x","_PID":"1"}`), 1); ok {
		t.Fatal("own entry should be skipped")
	}
}

// TestFollowsContainers runs Forwarder against a fake podman.
func TestFollowsContainers(t *testing.T) {
	dir := t.TempDir()
	podman := filepath.Join(dir, "podman")
	script := `#!/bin/sh
case "$1" in
ps) echo "ec-dns"; echo "other"; echo "ec-mattermost"; echo "ec-quiet";;
logs)
  for a; do last=$a; done
  case "$*" in *--since*) since=1;; esac
  if [ "$last" = ec-dns ] && [ -z "$since" ]; then
    echo '2026-12-20T18:00:00Z {"level":"INFO","msg":"service starting","component":"dns"}'
  fi
  if [ "$last" = ec-dns ]; then
    echo '2026-12-20T18:00:01Z {"level":"WARN","msg":"unknown zone","component":"dns"}'
  fi
  if [ "$last" = ec-mattermost ]; then
    echo '2026-12-20T18:00:02Z server started' >&2
  fi
  if [ "$last" = other ]; then echo '2026-12-20T18:00:03Z must not be included'; fi
  sleep 0.2;;
esac
`
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	expDir := filepath.Join(dir, "exp")
	exp, _ := logging.NewExporter(expDir, "vardagent")
	ctx, cancel := context.WithCancel(context.Background())
	f := &Forwarder{Exporter: exp, Podman: podman, StateDir: dir, Interval: 100 * time.Millisecond}
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	time.Sleep(time.Second)
	cancel()
	<-done

	b, _ := os.ReadFile(filepath.Join(expDir, "spool.jsonl"))
	s := string(b)
	// "unknown zone" is read every time podman restarts but only sent once.
	if strings.Count(s, "service starting") != 1 || strings.Count(s, "unknown zone") != 1 || strings.Count(s, "server started") != 1 {
		t.Fatalf("spool:\n%s", s)
	}
	if strings.Contains(s, "must not be included") || !strings.Contains(s, `"app":"ec-mattermost"`) {
		t.Fatalf("spool:\n%s", s)
	}
	// Each container is a host of its own in socd, also one that logs nothing.
	for _, want := range []string{`"app":"ec-dns","host":"dns"`, `"app":"ec-mattermost","host":"mattermost"`, `"app":"ec-quiet","host":"quiet"`} {
		if !strings.Contains(s, want) {
			t.Errorf("%s is missing in the spool:\n%s", want, s)
		}
	}
	if n := strings.Count(s, "container is running"); n != 3 {
		t.Errorf("%d status entries, want one per container:\n%s", n, s)
	}
	st, _ := os.ReadFile(filepath.Join(dir, stateFile))
	if !strings.Contains(string(st), "ec-dns") {
		t.Fatalf("positions were not saved: %s", st)
	}
}
