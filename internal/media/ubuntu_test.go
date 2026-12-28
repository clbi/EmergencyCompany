package media

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

func TestUbuntu(t *testing.T) {
	iso := "Ubuntu 26.04.10"
	sums := func(sum string) string {
		z := strings.Repeat("0", 64)
		return z + " *ubuntu-26.04-desktop-amd64.iso\n" + z + " *ubuntu-26.04.2-desktop-amd64.iso\n" +
			sum + " *ubuntu-26.04.10-desktop-amd64.iso\n" + z + " *ubuntu-26.04.11-live-server-amd64.iso\n"
	}
	list := sums(fmt.Sprintf("%x", sha256.Sum256([]byte(iso))))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(list))
		case "/ubuntu-26.04.10-desktop-amd64.iso":
			_, _ = w.Write([]byte(iso))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	prepare := func() agentapi.MediaStatus {
		t.Helper()
		s := &Store{Root: t.TempDir(), Extract: fakeExtract, Client: srv.Client(), Ubuntu: srv.URL + "/"}
		if _, err := s.Prepare(context.Background(), "ubuntu", agentapi.MediaRequest{Source: SourceUbuntu}); err != nil {
			t.Fatal(err)
		}
		st := wait(t, s, "ubuntu")
		// Only the unpacked directory is used, so the ISO does not stay on the disk.
		if _, err := os.Stat(filepath.Join(s.Root, "ubuntu.iso")); !os.IsNotExist(err) {
			t.Errorf("the ISO is still there: %v", err)
		}
		return st
	}
	if st := prepare(); st.State != agentapi.MediaReady || st.ISO != "" || st.Dir == "" {
		t.Fatalf("%+v", st)
	}
	list = sums(strings.Repeat("1", 64))
	if st := prepare(); st.State != agentapi.MediaFailed || !strings.Contains(st.Detail, "SHA-256") {
		t.Fatalf("wrong checksum: %+v", st)
	}
	list = "nothing here"
	if st := prepare(); st.State != agentapi.MediaFailed {
		t.Fatalf("no ISO: %+v", st)
	}
}
