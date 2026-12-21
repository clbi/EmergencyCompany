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

// installService kopierar programmet till Program Files och registrerar
// det som en tjänst som startar automatiskt och startas om om den kraschar.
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
		// Uppdatering: tjänsten finns redan.
		_, _ = s.Control(svc.Stop)
		time.Sleep(2 * time.Second)
	} else {
		s, err = m.CreateService(serviceName, dst, mgr.Config{
			DisplayName: "EmergencyCompany klientagent",
			Description: "Checkar in hos företagets klienthantering och ställer in datorn.",
			StartType:   mgr.StartAutomatic,
		}, "run")
		if err != nil {
			return err
		}
	}
	defer func() { _ = s.Close() }()
	setRecovery(s)
	if err := s.Start(); err != nil {
		// I Windows-installationens specialize-steg kan tjänsten inte alltid
		// startas; den startar vid nästa uppstart.
		fmt.Fprintln(os.Stderr, "tjänsten startar vid nästa uppstart:", err)
	}
	return nil
}

// setRecovery startar om tjänsten när den kraschar, och när den avslutas
// med fel, som den gör efter att ha bytt ut sig själv (ADR 0021).
func setRecovery(s *mgr.Service) {
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
	}, 24*3600)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
}

// ensureRecovery ställer in omstarten för en tjänst som installerats av en
// äldre agent.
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

// runService kör agenten som Windows-tjänst, eller i förgrunden.
func runService(run func(context.Context) error) error {
	if is, err := svc.IsWindowsService(); err == nil && is {
		ensureRecovery()
		return svc.Run(serviceName, handler{run: run})
	}
	return run(context.Background())
}
