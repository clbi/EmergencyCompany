package main

// The conductor's own machine trusts the company CA (issue: the kiosk showed
// "invalid TLS certificate" for the company's services). The kiosk's
// browser (WebKitGTK) and the tools on the machine read the system's trust
// store, so the CA is added there as soon as the PKI step has it, and again
// at start in case the machine was installed or restored before.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// systemCAFile is where Ubuntu's update-ca-certificates looks for local CAs.
var systemCAFile = "/usr/local/share/ca-certificates/ec-foretags-ca.crt"

// trustSystemCA puts pem in the system's trust store if it is not there
// already. It reports whether anything changed. Machines without
// update-ca-certificates (development machines) are left alone.
func trustSystemCA(ctx context.Context, pem []byte) (bool, error) {
	if _, err := exec.LookPath("update-ca-certificates"); err != nil {
		return false, nil
	}
	if old, err := os.ReadFile(systemCAFile); err == nil && string(old) == string(pem) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(systemCAFile), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(systemCAFile, pem, 0o644); err != nil {
		return false, err
	}
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "update-ca-certificates").CombinedOutput(); err != nil {
		return true, errors.New("update-ca-certificates: " + string(out))
	}
	// The kiosk's browser reads the trust store when it starts.
	_ = exec.CommandContext(cctx, "systemctl", "try-restart", "ec-kiosk.service").Run()
	return true, nil
}
