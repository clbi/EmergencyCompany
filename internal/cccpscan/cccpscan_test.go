package cccpscan

import (
	"archive/zip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const token = "0123456789abcdefghijklmnopqrstuv"

func writeZip(t *testing.T, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, c := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInstallToolStripsTopDirectory(t *testing.T) {
	r := &Runner{StateDir: t.TempDir()}
	z := writeZip(t, map[string]string{"wincompliance/unix/wincompliance.sh": "echo hej\n", "wincompliance/README.md": "x"})
	if err := r.InstallTool(z); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.StateDir, "tool", "unix", "wincompliance.sh")); err != nil {
		t.Fatal(err)
	}
	if r.ToolSHA256() == "" {
		t.Error("kontrollsumman saknas")
	}
	// Samma zip igen packas inte upp på nytt.
	marker := filepath.Join(r.StateDir, "tool", "kvar")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.InstallTool(z); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("verktyget packades upp igen trots samma zip")
	}
}

func TestInstallToolRefusesPathTraversal(t *testing.T) {
	r := &Runner{StateDir: t.TempDir()}
	z := writeZip(t, map[string]string{"a/../../ut.sh": "x", "b/ok": "y"})
	if err := r.InstallTool(z); err == nil {
		t.Fatal("arkiv med ../ godtogs")
	}
}

func TestSettingsValidate(t *testing.T) {
	for _, s := range []Settings{
		{Server: "http://cccp.exempel.se", Token: token},
		{Server: "https://cccp.exempel.se", Token: "kort"},
		{Server: "https://cccp.exempel.se", Token: token, Address: "inte-en-ip"},
	} {
		if s.Validate() == nil {
			t.Errorf("%+v godtogs", s)
		}
	}
	if err := (Settings{Server: "https://cccp.exempel.se", Token: token, Address: "10.20.0.20"}).Validate(); err != nil {
		t.Error(err)
	}
}

// fakeTool skriver ett skript som ersätter verktyget och sparar argument och
// miljö, och avslutas med code.
func fakeTool(t *testing.T, r *Runner, code int) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(r.StateDir, "tool"), 0o700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "anrop")
	r.Command = func(ctx context.Context, tool string, args []string) *exec.Cmd {
		script := `echo "$*" > "$OUT"; env | grep -E '^(WINCOMPLIANCE|CURL)_' | sort >> "$OUT"; echo misslyckat >&2; exit ` + string(rune('0'+code))
		c := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", script, "sh"}, args...)...)
		c.Env = append(os.Environ(), "OUT="+out)
		return c
	}
	return out
}

func TestScanPassesSettingsAndToken(t *testing.T) {
	r := &Runner{StateDir: t.TempDir()}
	out := fakeTool(t, r, 1) // slutkod 1 = kontroller som inte uppfylls, en lyckad skanning
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n\n::1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.HostsFile = hosts
	if err := r.Configure(Settings{Server: "https://cccp.exempel.se", Token: token, CA: "PEM", Address: "10.20.0.20"}); err != nil {
		t.Fatal(err)
	}
	st := r.Scan(context.Background())
	if !st.OK || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"scan --server https://cccp.exempel.se --sbom --format json", "WINCOMPLIANCE_ENROLLMENT_TOKEN=" + token,
		"WINCOMPLIANCE_KEY_FILE=" + filepath.Join(r.StateDir, "server-keys"), "CURL_CA_BUNDLE=" + filepath.Join(r.StateDir, "ca.crt")} {
		if !strings.Contains(got, want) {
			t.Errorf("saknar %q i\n%s", want, got)
		}
	}
	h, _ := os.ReadFile(hosts)
	if string(h) != "127.0.0.1 localhost\n\n::1 localhost\n10.20.0.20 cccp.exempel.se # emergencycompany cccp\n" {
		t.Errorf("hosts:\n%s", h)
	}
	// Ny adress ersätter raden.
	if err := r.Configure(Settings{Server: "https://cccp.exempel.se", Token: token, Address: "10.20.0.21"}); err != nil {
		t.Fatal(err)
	}
	h, _ = os.ReadFile(hosts)
	if strings.Count(string(h), "cccp.exempel.se") != 1 || !strings.Contains(string(h), "10.20.0.21 cccp") {
		t.Errorf("hosts:\n%s", h)
	}
	// Statusen finns kvar för en ny Runner.
	if st := (&Runner{StateDir: r.StateDir}).Status(); !st.OK || st.Server != "https://cccp.exempel.se" {
		t.Errorf("sparad status %+v", st)
	}
}

func TestScanReportsUploadFailure(t *testing.T) {
	r := &Runner{StateDir: t.TempDir()}
	fakeTool(t, r, 2)
	if err := r.Configure(Settings{Server: "https://cccp.exempel.se", Token: token}); err != nil {
		t.Fatal(err)
	}
	st := r.Scan(context.Background())
	if st.OK || !strings.Contains(st.Error, "did not reach") || !strings.Contains(st.Error, "misslyckat") {
		t.Fatalf("status %+v", st)
	}
}

func TestRunScansAfterConfigure(t *testing.T) {
	r := &Runner{StateDir: t.TempDir()}
	out := fakeTool(t, r, 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	// Run kan skriva i StateDir; vänta in den innan katalogen tas bort.
	defer func() { cancel(); <-done }()
	if err := r.Configure(Settings{Server: "https://cccp.exempel.se", Token: token}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(out); err == nil && r.Status().OK {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("ingen skanning efter Configure")
}
