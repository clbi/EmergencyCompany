package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustSystemCA(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	for _, name := range []string{"update-ca-certificates", "systemctl"} {
		script := "#!/bin/sh\necho " + name + " \"$@\" >> " + calls + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	old := systemCAFile
	systemCAFile = filepath.Join(t.TempDir(), "ca-certificates", "ec-foretags-ca.crt")
	t.Cleanup(func() { systemCAFile = old })

	pem := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	changed, err := trustSystemCA(context.Background(), pem)
	if err != nil || !changed {
		t.Fatalf("first time: changed=%v err=%v", changed, err)
	}
	if b, _ := os.ReadFile(systemCAFile); string(b) != string(pem) {
		t.Fatalf("the CA was not written: %q", b)
	}
	if b, _ := os.ReadFile(calls); string(b) != "update-ca-certificates\nsystemctl try-restart ec-kiosk.service\n" {
		t.Fatalf("calls: %q", b)
	}
	if changed, err := trustSystemCA(context.Background(), pem); err != nil || changed {
		t.Fatalf("second time should do nothing: changed=%v err=%v", changed, err)
	}

	t.Setenv("PATH", t.TempDir())
	if changed, err := trustSystemCA(context.Background(), []byte("other")); err != nil || changed {
		t.Fatalf("without update-ca-certificates: changed=%v err=%v", changed, err)
	}
}
