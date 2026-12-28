//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func runAsService(dir, listen string, demo bool) bool { return false }

func notifyContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
