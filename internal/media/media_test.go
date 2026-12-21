package media

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// fakeExtract pretends to unpack a Windows medium.
func fakeExtract(_ context.Context, iso, dir string) error {
	if _, err := os.Stat(iso); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "sources"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "sources", "lang.ini"), []byte("\ufeff[Available UI Languages]\r\nsv-SE = 3\r\n\r\n[Fallback Languages]\r\nsv-SE = en-us\r\n"), 0o644)
}

func wait(t *testing.T, s *Store, name string) agentapi.MediaStatus {
	t.Helper()
	for range 200 {
		st, _ := s.Get(name)
		if st.State != agentapi.MediaPreparing {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the medium never became ready")
	return agentapi.MediaStatus{}
}

func TestDownloadAndExtract(t *testing.T) {
	data := []byte("not really an ISO")
	sum := sha256.Sum256(data)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/win11.iso" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	root := t.TempDir()
	s := &Store{Root: root, Extract: fakeExtract, Client: srv.Client()}

	if _, err := s.Prepare(context.Background(), "windows", agentapi.MediaRequest{Source: srv.URL + "/win11.iso", SHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	st := wait(t, s, "windows")
	if st.State != agentapi.MediaReady || st.Language != "sv-SE" || st.Dir != filepath.Join(root, "windows") || st.ISO != filepath.Join(root, "windows.iso") {
		t.Fatalf("%+v", st)
	}
	// After a restart the medium remains.
	s2 := &Store{Root: root}
	if st2, ok := s2.Get("windows"); !ok || st2.State != agentapi.MediaReady {
		t.Fatalf("after restart: %+v", st2)
	}

	if _, err := s.Prepare(context.Background(), "wrong", agentapi.MediaRequest{Source: srv.URL + "/win11.iso", SHA256: hex.EncodeToString(make([]byte, 32))}); err != nil {
		t.Fatal(err)
	}
	if st := wait(t, s, "wrong"); st.State != agentapi.MediaFailed {
		t.Fatalf("wrong checksum was accepted: %+v", st)
	}
	if _, err := s.Prepare(context.Background(), "missing", agentapi.MediaRequest{Source: srv.URL + "/does-not-exist.iso"}); err != nil {
		t.Fatal(err)
	}
	if st := wait(t, s, "missing"); st.State != agentapi.MediaFailed {
		t.Fatalf("404 was accepted: %+v", st)
	}
}

func TestLocalPathAndValidation(t *testing.T) {
	iso := filepath.Join(t.TempDir(), "win.iso")
	_ = os.WriteFile(iso, []byte("x"), 0o644)
	s := &Store{Root: t.TempDir(), Extract: fakeExtract}
	if _, err := s.Prepare(context.Background(), "lokal", agentapi.MediaRequest{Source: iso}); err != nil {
		t.Fatal(err)
	}
	if st := wait(t, s, "lokal"); st.State != agentapi.MediaReady || st.ISO != iso {
		t.Fatalf("%+v", st)
	}
	for _, src := range []string{"http://okrypterat/x.iso", "relativ.iso", ""} {
		if _, err := s.Prepare(context.Background(), "x", agentapi.MediaRequest{Source: src}); err == nil {
			t.Errorf("%q was accepted", src)
		}
	}
	if _, err := s.Prepare(context.Background(), "../x", agentapi.MediaRequest{Source: iso}); err == nil {
		t.Error("invalid name was accepted")
	}
}
