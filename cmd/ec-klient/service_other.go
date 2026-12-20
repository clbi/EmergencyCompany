//go:build !windows && !linux && !darwin

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// installService gör inget utanför Windows; kör "ec-klient run" själv.
func installService() error { return nil }

func runService(run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
