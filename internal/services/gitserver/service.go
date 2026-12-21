// Package gitserver kör git-servern för miljörepot (ADR 0022): Forgejo från
// en låst containeravbild, med ec-svc inmonterad som startar den. Tjänsten
// skriver Forgejos konfiguration, skapar dirigentens konto och kopplar
// inloggningen till identitetstjänsten (OIDC). Organisationen, repot,
// skyddet av main och webhooken sätter dirigenten upp via Forgejos API.
package gitserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/clbi/emergencycompany/internal/svc"
)

// Image är Forgejos låsta version (LTS). Den uppdateras som de andra
// avbilderna (ADR 0021) och står också i image/avbilder.txt.
const Image = "codeberg.org/forgejo/forgejo:11.0"

// Port är Forgejos HTTPS-port i containern.
const Port = 3000

// Användaren git i Forgejos avbild.
const (
	gitUID = 1000
	gitGID = 1000
)

// DirigentUser är dirigentens konto på git-servern.
const DirigentUser = "dirigenten"

// Config är tjänstens konfiguration. I /etc/ec finns också tls.crt, tls.key,
// ca.crt (företagets CA, för identitetstjänsten), client-secret (OIDC) och
// dirigent-password (dirigentens konto).
type Config struct {
	// Name är företagets namn, som visas i Forgejo.
	Name string `json:"name"`
	// Domain är git-serverns namn, till exempel git.exempel.se.
	Domain string `json:"domain"`
	// Issuer är identitetstjänsten, till exempel https://id.exempel.se.
	Issuer string `json:"issuer"`
	// ClientID är git-serverns klient i identitetstjänsten.
	ClientID string `json:"clientId"`
	// AdminGroup blir administratörer och får skriva i miljörepot.
	AdminGroup string `json:"adminGroup"`
	// Org är organisationen där miljörepot ligger.
	Org string `json:"org"`
	// DirigentEmail är dirigentens kontos e-postadress.
	DirigentEmail string `json:"dirigentEmail"`
	// WebhookHosts är adresserna som webhooks får gå till (dirigenten).
	WebhookHosts []string `json:"webhookHosts,omitempty"`
}

func (c *Config) validate() error {
	switch {
	case c.Domain == "":
		return errors.New("domain saknas")
	case c.Issuer == "" || c.ClientID == "":
		return errors.New("issuer och clientId krävs")
	case c.Org == "" || c.AdminGroup == "":
		return errors.New("org och adminGroup krävs")
	}
	if c.DirigentEmail == "" {
		c.DirigentEmail = DirigentUser + "@" + strings.TrimPrefix(c.Domain, "git.")
	}
	if c.Name == "" {
		c.Name = "Environment repo"
	}
	return nil
}

// Service är git-servern.
var Service = svc.Service{
	Name:        "git",
	Description: "git-servern (Forgejo) för miljörepot",
	Run:         run,
}

// Forgejo kör Forgejos kommandon som användaren git.
type Forgejo struct {
	Bin    string // forgejo
	Work   string // /data/forgejo
	Config string // app.ini
	// Run kör ett kommando; byts ut i tester.
	Run func(ctx context.Context, name string, args []string, env []string) ([]byte, error)
}

// Cmd kör forgejo med args.
func (f *Forgejo) Cmd(ctx context.Context, args ...string) (string, error) {
	out, err := f.Run(ctx, f.Bin, append([]string{"--config", f.Config, "--work-path", f.Work}, args...), f.env())
	if err != nil {
		return "", fmt.Errorf("forgejo %s: %w: %s", strings.Join(args[:min(3, len(args))], " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (f *Forgejo) env() []string {
	return []string{"HOME=" + filepath.Join(f.Work, "home"), "USER=git", "FORGEJO_WORK_DIR=" + f.Work,
		"GITEA_WORK_DIR=" + f.Work, "SSL_CERT_FILE=" + filepath.Join(f.Work, "ca.pem")}
}

// execAsGit kör ett kommando som användaren git.
func execAsGit(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin"}, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gitUID, Gid: gitGID}}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

func run(ctx context.Context, env *svc.Env) error {
	var cfg Config
	if err := env.Config(&cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	secret, err := env.File("client-secret")
	if err != nil {
		return fmt.Errorf("client-secret saknas: %w", err)
	}
	pw, err := env.File("dirigent-password")
	if err != nil {
		return fmt.Errorf("dirigent-password saknas: %w", err)
	}
	work := filepath.Join(env.DataDir, "forgejo")
	f := &Forgejo{Bin: "forgejo", Work: work, Config: filepath.Join(work, "app.ini"), Run: execAsGit}
	if err := prepare(env, f); err != nil {
		return err
	}
	if err := Setup(ctx, f, cfg, strings.TrimSpace(string(secret)), strings.TrimSpace(string(pw)), env.Log); err != nil {
		return err
	}
	env.Log.Info("the git server is starting", "address", "https://"+cfg.Domain)
	cmd := exec.CommandContext(ctx, f.Bin, "--config", f.Config, "--work-path", f.Work, "web")
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin"}, f.env()...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gitUID, Gid: gitGID}}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// prepare skapar katalogerna, ger dem till git och lägger företagets CA bland
// de betrodda så att Forgejo litar på identitetstjänsten.
func prepare(env *svc.Env, f *Forgejo) error {
	for _, d := range []string{f.Work, filepath.Join(f.Work, "home"), filepath.Join(f.Work, "repos")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	ca, err := env.File("ca.crt")
	if err != nil {
		return fmt.Errorf("ca.crt saknas: %w", err)
	}
	system, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err := os.WriteFile(filepath.Join(f.Work, "ca.pem"), append(append(system, '\n'), ca...), 0o644); err != nil {
		return err
	}
	// Forgejo läser certifikatet som git; /etc/ec är bara läsbart för root.
	for _, n := range []string{"tls.crt", "tls.key"} {
		b, err := env.File(n)
		if err != nil {
			return fmt.Errorf("%s saknas: %w", n, err)
		}
		if err := os.WriteFile(filepath.Join(f.Work, n), b, 0o600); err != nil {
			return err
		}
	}
	// Forgejo kör som git och måste kunna gå igenom katalogerna ovanför
	// arbetskatalogen (tjänstens /data är bara root:s). Bara x, inte r: git
	// kan inte lista något där.
	if err := traversable(f.Work); err != nil {
		return err
	}
	return filepath.Walk(f.Work, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, gitUID, gitGID)
	})
}

// traversable ger alla rätt att gå igenom (men inte lista) katalogerna
// ovanför dir.
func traversable(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for d := filepath.Dir(abs); d != filepath.Dir(d); d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil {
			return err
		}
		if m := fi.Mode().Perm(); m&0o011 != 0o011 {
			if err := os.Chmod(d, m|0o011); err != nil {
				return err
			}
		}
	}
	return nil
}

// Setup skriver konfigurationen, skapar databasen, dirigentens konto och
// inloggningen via identitetstjänsten. Den kan köras vid varje start.
func Setup(ctx context.Context, f *Forgejo, cfg Config, clientSecret, dirigentPassword string, log *slog.Logger) error {
	secrets, err := loadSecrets(ctx, f)
	if err != nil {
		return err
	}
	if err := os.WriteFile(f.Config, []byte(AppIni(cfg, f.Work, secrets)), 0o600); err != nil {
		return err
	}
	_ = os.Lchown(f.Config, gitUID, gitGID)
	if _, err := f.Cmd(ctx, "migrate"); err != nil {
		return err
	}
	users, err := f.Cmd(ctx, "admin", "user", "list")
	if err != nil {
		return err
	}
	if hasRow(users, 1, DirigentUser) {
		if _, err := f.Cmd(ctx, "admin", "user", "change-password", "--username", DirigentUser,
			"--password", dirigentPassword, "--must-change-password=false"); err != nil {
			return err
		}
	} else {
		log.Info("creating the conductor's account on the git server")
		if _, err := f.Cmd(ctx, "admin", "user", "create", "--username", DirigentUser, "--password", dirigentPassword,
			"--email", cfg.DirigentEmail, "--admin", "--must-change-password=false"); err != nil {
			return err
		}
	}
	teams, _ := json.Marshal(map[string]map[string][]string{cfg.AdminGroup: {cfg.Org: {cfg.AdminGroup}}})
	oauth := []string{"--name", "id", "--provider", "openidConnect", "--key", cfg.ClientID, "--secret", clientSecret,
		"--auto-discover-url", strings.TrimRight(cfg.Issuer, "/") + "/.well-known/openid-configuration",
		"--scopes", "openid", "--scopes", "profile", "--scopes", "email", "--scopes", "groups",
		"--group-claim-name", "groups", "--admin-group", cfg.AdminGroup,
		"--group-team-map", string(teams), "--group-team-map-removal", "--skip-local-2fa"}
	sources, err := f.Cmd(ctx, "admin", "auth", "list")
	if err != nil {
		return err
	}
	if id := rowID(sources, "id"); id != "" {
		_, err = f.Cmd(ctx, append([]string{"admin", "auth", "update-oauth", "--id", id}, oauth...)...)
	} else {
		log.Info("connecting the sign-in to the identity service", "issuer", cfg.Issuer)
		_, err = f.Cmd(ctx, append([]string{"admin", "auth", "add-oauth"}, oauth...)...)
	}
	return err
}

// Secrets är Forgejos egna nycklar, skapade vid första starten.
type Secrets struct {
	SecretKey     string `json:"secretKey"`
	InternalToken string `json:"internalToken"`
	JWTSecret     string `json:"jwtSecret"`
	LFSJWTSecret  string `json:"lfsJwtSecret"`
}

func loadSecrets(ctx context.Context, f *Forgejo) (Secrets, error) {
	path := filepath.Join(f.Work, "nycklar.json")
	var s Secrets
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s); err != nil {
			return s, err
		}
		return s, nil
	}
	for _, x := range []struct {
		name string
		dst  *string
	}{{"SECRET_KEY", &s.SecretKey}, {"INTERNAL_TOKEN", &s.InternalToken}, {"JWT_SECRET", &s.JWTSecret}, {"JWT_SECRET", &s.LFSJWTSecret}} {
		out, err := f.Cmd(ctx, "generate", "secret", x.name)
		if err != nil {
			return s, err
		}
		*x.dst = strings.TrimSpace(out)
	}
	b, _ := json.Marshal(s)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return s, err
	}
	_ = os.Lchown(path, gitUID, gitGID)
	return s, nil
}

// AppIni är Forgejos konfiguration.
func AppIni(cfg Config, work string, s Secrets) string {
	hosts := "private"
	if len(cfg.WebhookHosts) > 0 {
		hosts = strings.Join(cfg.WebhookHosts, ",")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "APP_NAME = %s\nRUN_USER = git\nRUN_MODE = prod\nWORK_PATH = %s\n\n", "Environment repo – "+cfg.Name, work)
	section := func(name string, kv ...string) {
		fmt.Fprintf(&b, "[%s]\n", name)
		for i := 0; i+1 < len(kv); i += 2 {
			fmt.Fprintf(&b, "%s = %s\n", kv[i], kv[i+1])
		}
		b.WriteString("\n")
	}
	section("server", "PROTOCOL", "https", "DOMAIN", cfg.Domain, "ROOT_URL", "https://"+cfg.Domain+"/",
		"HTTP_ADDR", "0.0.0.0", "HTTP_PORT", strconv.Itoa(Port),
		"CERT_FILE", filepath.Join(work, "tls.crt"), "KEY_FILE", filepath.Join(work, "tls.key"),
		"DISABLE_SSH", "true", "START_SSH_SERVER", "false", "LFS_START_SERVER", "false", "OFFLINE_MODE", "true",
		"LFS_JWT_SECRET", s.LFSJWTSecret)
	section("database", "DB_TYPE", "sqlite3", "PATH", filepath.Join(work, "forgejo.db"))
	section("repository", "ROOT", filepath.Join(work, "repos"), "DEFAULT_BRANCH", "main",
		"DISABLE_MIGRATIONS", "true", "DISABLE_STARS", "true")
	section("security", "INSTALL_LOCK", "true", "SECRET_KEY", s.SecretKey, "INTERNAL_TOKEN", s.InternalToken,
		"PASSWORD_HASH_ALGO", "argon2")
	section("oauth2", "JWT_SECRET", s.JWTSecret)
	section("service", "DISABLE_REGISTRATION", "false", "ALLOW_ONLY_EXTERNAL_REGISTRATION", "true",
		"REQUIRE_SIGNIN_VIEW", "true", "DEFAULT_ALLOW_CREATE_ORGANIZATION", "false", "ENABLE_NOTIFY_MAIL", "false",
		"SHOW_REGISTRATION_BUTTON", "false")
	section("oauth2_client", "ENABLE_AUTO_REGISTRATION", "true", "USERNAME", "nickname", "ACCOUNT_LINKING", "auto",
		"UPDATE_AVATAR", "false", "OPENID_CONNECT_SCOPES", "profile email groups")
	section("openid", "ENABLE_OPENID_SIGNIN", "false", "ENABLE_OPENID_SIGNUP", "false")
	section("webhook", "ALLOWED_HOST_LIST", hosts, "SKIP_TLS_VERIFY", "false")
	section("session", "COOKIE_SECURE", "true")
	section("mailer", "ENABLED", "false")
	section("log", "MODE", "console", "LEVEL", "Info")
	return b.String()
}

// hasRow är sant när någon rad i Forgejos tabellutskrift har value i
// kolumnen col (räknat från 0).
func hasRow(table string, col int, value string) bool {
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) > col && f[col] == value {
			return true
		}
	}
	return false
}

// rowID ger ID:t (första kolumnen) på raden vars namn (andra kolumnen) är name.
func rowID(table, name string) string {
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && f[1] == name {
			if _, err := strconv.Atoi(f[0]); err == nil {
				return f[0]
			}
		}
	}
	return ""
}
