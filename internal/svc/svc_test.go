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
		{Name: "fel", Run: func(context.Context, *Env) error { return errors.New("trasig") }},
		{Name: "strikt", Run: func(_ context.Context, env *Env) error {
			var v struct{ Annat int }
			return env.Config(&v)
		}},
	}
	var out bytes.Buffer
	if code := run([]string{"ok"}, services, &out); code != 0 || got.Port != 53 {
		t.Fatalf("kod %d, port %d: %s", code, got.Port, out.String())
	}
	if code := run([]string{"fel"}, services, &out); code != 1 || !strings.Contains(out.String(), "trasig") {
		t.Fatalf("kod %d: %s", code, out.String())
	}
	if code := run([]string{"strikt"}, services, &out); code != 1 {
		t.Fatal("okänt fält i konfigurationen godtogs")
	}
	if code := run([]string{"finns-inte"}, services, &out); code != 2 {
		t.Fatal("okänd tjänst")
	}
	// Tjänsterna loggar bara till stderr; värdagenten skickar vidare till socd.
	if Exists(filepath.Join(dataDir, "logg")) {
		t.Fatal("tjänsten ska inte buffra loggar själv")
	}
	if !strings.Contains(out.String(), `"msg":"the service is starting"`) {
		t.Fatalf("ingen JSON-logg på stderr: %s", out.String())
	}
}
