//go:build !windows && !linux && !darwin

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// installService does nothing outside Windows; run "ec-klient run" yourself.
func installService() error { return nil }

func runService(run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
