package gitserver

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeForgejo answers like forgejo and records the commands.
type fakeForgejo struct {
	cmds    []string
	users   string
	sources string
}

func (f *fakeForgejo) run(_ context.Context, _ string, args []string, _ []string) ([]byte, error) {
	cmd := strings.Join(args[4:], " ")
	f.cmds = append(f.cmds, cmd)
	switch {
	case strings.HasPrefix(cmd, "generate secret"):
		return []byte("key-" + args[len(args)-1] + "\n"), nil
	case cmd == "admin user list":
		return []byte(f.users), nil
	case cmd == "admin auth list":
		return []byte(f.sources), nil
	}
	return nil, nil
}

func TestSetup(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()
	cfg := Config{Name: "Contoso", Domain: "git.contoso.se", Issuer: "https://id.contoso.se", ClientID: "git",
		AdminGroup: "admins", Org: "foretaget", WebhookHosts: []string{"10.20.0.2"}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	fake := &fakeForgejo{users: "ID   Username Email IsActive IsAdmin 2FA\n", sources: "ID Name Type Enabled\n"}
	f := &Forgejo{Bin: "forgejo", Work: work, Config: filepath.Join(work, "app.ini"), Run: fake.run}
	if err := Setup(ctx, f, cfg, "hemligt", "pw", slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(fake.cmds, "\n")
	for _, want := range []string{
		"migrate",
		"admin user create --username dirigenten --password pw --email dirigenten@contoso.se --admin",
		`admin auth add-oauth --name id --provider openidConnect --key git --secret hemligt --auto-discover-url https://id.contoso.se/.well-known/openid-configuration`,
		`--admin-group admins --group-team-map {"admins":{"foretaget":["admins"]}}`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}

	// Second start: the account and the sign-in exist and are updated, and
	// the keys are not created again.
	fake.cmds = nil
	fake.users = "ID   Username   Email IsActive IsAdmin 2FA\n1    dirigenten dirigenten@contoso.se true true false\n"
	fake.sources = "ID Name Type Enabled\n1  id   OAuth2 true\n"
	if err := Setup(ctx, f, cfg, "hemligt", "pw2", slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	all = strings.Join(fake.cmds, "\n")
	if strings.Contains(all, "generate") || strings.Contains(all, "user create") || strings.Contains(all, "add-oauth") {
		t.Errorf("redid what already existed:\n%s", all)
	}
	if !strings.Contains(all, "change-password --username dirigenten --password pw2") || !strings.Contains(all, "update-oauth --id 1 --name id") {
		t.Errorf("did not update:\n%s", all)
	}
}

func TestAppIni(t *testing.T) {
	ini := AppIni(Config{Name: "Contoso", Domain: "git.contoso.se", WebhookHosts: []string{"10.20.0.2"}}, "/data/forgejo",
		Secrets{SecretKey: "s", InternalToken: "i", JWTSecret: "j"})
	for _, want := range []string{"ROOT_URL = https://git.contoso.se/", "PROTOCOL = https", "DISABLE_SSH = true",
		"ALLOW_ONLY_EXTERNAL_REGISTRATION = true", "REQUIRE_SIGNIN_VIEW = true", "ALLOWED_HOST_LIST = 10.20.0.2",
		"INSTALL_LOCK = true", "SECRET_KEY = s", "DB_TYPE = sqlite3", "USERNAME = nickname"} {
		if !strings.Contains(ini, want) {
			t.Errorf("missing %q:\n%s", want, ini)
		}
	}
}

func TestTraversable(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	work := filepath.Join(data, "forgejo")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := traversable(work); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(data)
	if fi.Mode().Perm() != 0o711 {
		t.Errorf("/data has %o, want 711", fi.Mode().Perm())
	}
}
