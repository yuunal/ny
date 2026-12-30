//go:build !windows

package main

import (
	"context"
	"errors"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"agenv/internal/proto"
)

func logf(f string, a ...any) { log.Printf(f, a...) }

func defaultDataDir() string { return "agent-data" }

func collectInventory() proto.Inventory {
	h, _ := os.Hostname()
	osn := runtime.GOOS
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				osn = strings.Trim(l[12:], `"`)
			}
		}
	}
	return proto.Inventory{Hostname: h, OS: osn, User: os.Getenv("USER"), Cores: runtime.NumCPU()}
}

// Windows dışında yalnızca deneme için: AGENV_FAKE=1 ise sahte yazılım listesi döner.
func collectSoftware() []proto.SW {
	if os.Getenv("AGENV_FAKE") == "" {
		return []proto.SW{}
	}
	return []proto.SW{
		{Key: "64:{11111111-2222-3333-4444-555555555555}", Name: "Test Uygulaması", Version: "1.2.3", Publisher: "Deneme A.Ş.", Silent: true},
		{Key: "64:Ornek7Zip", Name: "7-Zip", Version: "23.01", Publisher: "Igor Pavlov"},
	}
}

func uninstallSoftware(ctx context.Context, key, args string) (string, error) {
	return "", errors.New("bu platformda kaldırma desteklenmiyor")
}

func runInstaller(ctx context.Context, path, kind, args string) (string, error) {
	return "", errors.New("bu platformda kurulum desteklenmiyor")
}

func setPortBlock(ctx context.Context, port int, block bool) (string, error) {
	return "", errors.New("bu platformda port engelleme desteklenmiyor")
}

func collectSess(ctx context.Context, since time.Time) ([]proto.SessEvent, time.Time, error) {
	return nil, time.Now(), errors.New("bu platformda desteklenmiyor")
}

func restartSelf() { os.Exit(0) }

func collectUSB(ctx context.Context) *proto.USBInfo { return nil }

func collectSec(ctx context.Context) *proto.SecInfo { return nil }

func collectBackup(ctx context.Context) *proto.BackupInfo { return nil }

func updateAV(ctx context.Context) (string, error) {
	return "", errors.New("bu platformda desteklenmiyor")
}

func enableFirewall(ctx context.Context) (string, error) {
	return "", errors.New("bu platformda desteklenmiyor")
}
