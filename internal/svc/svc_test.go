package svc

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunAndConfig(t *testing.T) {
	cfgDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"port":53}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EC_CONFIG_DIR", cfgDir)
	t.Setenv("EC_DATA_DIR", dataDir)

	var got struct{ Port int }
	services := []Service{
		{Name: "ok", Run: func(_ context.Context, env *Env) error { return env.Config(&got) }},
		{Name: "fail", Run: func(context.Context, *Env) error { return errors.New("broken") }},
		{Name: "strikt", Run: func(_ context.Context, env *Env) error {
			var v struct{ Annat int }
			return env.Config(&v)
		}},
	}
	var out bytes.Buffer
	if code := run([]string{"ok"}, services, &out); code != 0 || got.Port != 53 {
		t.Fatalf("kod %d, port %d: %s", code, got.Port, out.String())
	}
	// A container from before the services got English names (ADR 0053).
	if code := run([]string{"valv"}, []Service{{Name: "vault", Run: func(context.Context, *Env) error { return nil }}}, &out); code != 0 {
		t.Fatalf("the old name does not start the service: %s", out.String())
	}
	if code := run([]string{"fail"}, services, &out); code != 1 || !strings.Contains(out.String(), "broken") {
		t.Fatalf("kod %d: %s", code, out.String())
	}
	if code := run([]string{"strikt"}, services, &out); code != 1 {
		t.Fatal("unknown field in the configuration accepted")
	}
	if code := run([]string{"does-not-exist"}, services, &out); code != 2 {
		t.Fatal("unknown service")
	}
	// The services log only to stderr; the host agent forwards to socd.
	if Exists(filepath.Join(dataDir, "logg")) {
		t.Fatal("the service should not buffer logs itself")
	}
	if !strings.Contains(out.String(), `"msg":"the service is starting"`) {
		t.Fatalf("no JSON log on stderr: %s", out.String())
	}
}
