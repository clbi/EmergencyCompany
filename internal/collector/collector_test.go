package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/export"
	"github.com/clbi/emergencycompany/internal/services/intake"
)

const pass = "correct horse battery"

// The example "PUT Object" in Amazon's description of signature version 4.
func TestS3Signature(t *testing.T) {
	r, err := http.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/"+awsEscape("test$file.text"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	r.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
	sum := sha256.Sum256([]byte("Welcome to Amazon S3."))
	S3{Region: "us-east-1", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}.
		sign(r, hex.EncodeToString(sum[:]), time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	const want = "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
	if got := r.Header.Get("Authorization"); !strings.HasSuffix(got, want) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func users(names ...string) *export.Bundle {
	b := export.New("test")
	for _, n := range names {
		b.Users = append(b.Users, export.User{UID: n, GivenName: n, Surname: "Test"})
	}
	return b
}

func TestRun(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	stick, folder := t.TempDir(), t.TempDir()
	for _, n := range []string{"saved-by-hand.ecx", MarkerFile} {
		if err := os.WriteFile(filepath.Join(stick, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var objects []string
	bucket := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPut || !export.IsEncrypted(data) || r.Header.Get("Content-Md5") == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		objects = append(objects, r.URL.Path)
	}))
	defer bucket.Close()

	readErr, stickIn := error(nil), true
	c := &Collector{Dir: filepath.Join(t.TempDir(), "collector"), Tool: "test",
		Read: func(_ context.Context, source string, _ Config) (*export.Bundle, error) {
			if source != "ad" {
				t.Errorf("read %s", source)
			}
			return users("anna", "bertil"), readErr
		},
		now: func() time.Time { return now }, http: bucket.Client(),
		sticks: func() ([]string, func()) {
			if !stickIn {
				return nil, func() {}
			}
			return []string{stick}, func() {}
		}}
	if _, err := c.Run(t.Context()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("not set up: %v", err)
	}
	key, err := export.NewSealKey(pass)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := export.NewDocument(export.DocumentKinds[0].ID, "Plan", "plan.txt", []byte("call everyone"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Company: "Contoso AB", Key: key, Time: "02:00", AD: &AD{}, Targets: Targets{USB: true, Folder: folder,
		S3: &S3{Endpoint: bucket.URL, Region: "eu", Bucket: "crisis", Prefix: "/packages/", AccessKey: "a", SecretKey: "b"}}}
	if err := c.Save(cfg, []export.Document{doc}); err != nil {
		t.Fatal(err)
	}
	if i, err := os.Stat(filepath.Join(c.Dir, configFile)); err != nil || i.Mode().Perm() != 0o600 {
		t.Fatalf("the configuration can be read by others: %v %v", i, err)
	}

	st, err := c.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.Package != "emergencycompany-export-20261201-020000.ecx" || !slices.Equal(objects, []string{"/crisis/packages/" + st.Package}) {
		t.Fatalf("package %s, objects %v", st.Package, objects)
	}
	if at, err := PackageTime(st.Package); err != nil || !at.Equal(now) {
		t.Fatalf("time from the name: %v %v", at, err)
	}
	read := func(dir, name string) *export.Bundle {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := export.Read(data, pass)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := read(stick, st.Package)
	if len(b.Users) != 2 || len(b.Documents) != 1 || string(b.Documents[0].Data) != "call everyone" || b.Manifest.Suggestions.Company != "Contoso AB" {
		t.Fatalf("the package: %+v", b)
	}

	// The next days: Active Directory is gone and the stick is out. What was
	// read last is still in the package, and the folder gets it.
	readErr, stickIn = errors.New("no answer"), false
	first := now
	now = now.AddDate(0, 0, 1)
	st, err = c.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "ad: no answer") || !strings.Contains(err.Error(), "usb: no EmergencyCompany USB stick") {
		t.Fatalf("errors: %v", err)
	}
	if !st.Sources["ad"].LastOK.Equal(first) || !st.Targets["folder"].LastOK.Equal(now) || c.Status().Package != st.Package {
		t.Fatalf("status: %+v", st)
	}
	b = read(folder, st.Package)
	if len(b.Users) != 2 || len(b.Manifest.Warnings) != 1 || !strings.Contains(b.Manifest.Warnings[0], "2026-12-01") {
		t.Fatalf("with old data: %d users, %v", len(b.Users), b.Manifest.Warnings)
	}

	// The oldest are cleared away, but never what somebody saved by hand.
	readErr, stickIn = nil, true
	for range 7 {
		now = now.AddDate(0, 0, 1)
		if _, err := c.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	onStick, _ := Packages(stick)
	inFolder, _ := Packages(folder)
	if len(onStick) != keepOnStick || len(inFolder) != keepFiles || onStick[1] != inFolder[keepFiles-1] {
		t.Fatalf("stick %v, folder %v", onStick, inFolder)
	}
	if _, err := os.Stat(filepath.Join(stick, "saved-by-hand.ecx")); err != nil {
		t.Fatal(err)
	}
}

func TestIsStick(t *testing.T) {
	d := t.TempDir()
	if isStick(d) {
		t.Fatal("an ordinary stick was taken for ours")
	}
	if err := os.WriteFile(filepath.Join(d, MarkerFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !isStick(d) {
		t.Fatal("the marker file was not found")
	}
	old := t.TempDir()
	if err := os.MkdirAll(filepath.Join(old, "EFI", "Linux"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "EFI", "Linux", "emergencycompany_1.efi"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !isStick(old) {
		t.Fatal("an older stick was not recognised")
	}
}

func TestCheck(t *testing.T) {
	key, err := export.NewSealKey(pass)
	if err != nil {
		t.Fatal(err)
	}
	ok := Config{Key: key, Time: "02:00", Targets: Targets{USB: true}}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(*Config){
		"passphrase":           func(c *Config) { c.Key = export.SealKey{} },
		"hh:mm":                func(c *Config) { c.Time = "24:00" },
		"at least one place":   func(c *Config) { c.Targets = Targets{} },
		"whole path":           func(c *Config) { c.Targets.Folder = "backup" },
		"both account and":     func(c *Config) { c.AD = &AD{User: "x"} },
		"tenant":               func(c *Config) { c.Entra = &Entra{Tenant: "x"} },
		"DHCP server":          func(c *Config) { c.DHCP = &DHCP{} },
		"S3 address":           func(c *Config) { c.Targets.S3 = &S3{Endpoint: "http://s3.example.com", Bucket: "crisis"} },
		"code from the conduc": func(c *Config) { c.Targets.Intake = (intake.Code{Addr: "x:1"}).String() },
	} {
		c := ok
		change(&c)
		if err := c.Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
