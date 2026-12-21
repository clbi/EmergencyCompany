//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "ec-klient"

// installService copies the program to Program Files and registers
// it as a service that starts automatically and is restarted if it crashes.
func installService() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dstDir := filepath.Join(os.Getenv("ProgramFiles"), "ec-klient")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	dst := filepath.Join(dstDir, "ec-klient.exe")
	if err := copyFile(src, dst); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err == nil {
		// Update: the service already exists.
		_, _ = s.Control(svc.Stop)
		time.Sleep(2 * time.Second)
	} else {
		s, err = m.CreateService(serviceName, dst, mgr.Config{
			DisplayName: "EmergencyCompany klientagent",
			Description: "Checks in with the company's client management and configures the computer.",
			StartType:   mgr.StartAutomatic,
		}, "run")
		if err != nil {
			return err
		}
	}
	defer func() { _ = s.Close() }()
	setRecovery(s)
	if err := s.Start(); err != nil {
		// In the Windows installation's specialize pass the service cannot always
		// be started; it starts at the next boot.
		fmt.Fprintln(os.Stderr, "the service starts at the next boot:", err)
	}
	return nil
}

// setRecovery restarts the service when it crashes, and when it exits
// with an error, as it does after replacing itself (ADR 0021).
func setRecovery(s *mgr.Service) {
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
	}, 24*3600)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
}

// ensureRecovery sets up the restart for a service that was installed by an
// older agent.
func ensureRecovery() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	setRecovery(s)
}

func copyFile(src, dst string) error {
	if src == dst {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst + ".ny")
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(dst+".ny", dst)
}

type handler struct{ run func(context.Context) error }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case <-done:
			cancel()
			return false, 1
		}
	}
}

// runService runs the agent as a Windows service, or in the foreground.
func runService(run func(context.Context) error) error {
	if is, err := svc.IsWindowsService(); err == nil && is {
		ensureRecovery()
		return svc.Run(serviceName, handler{run: run})
	}
	return run(context.Background())
}
