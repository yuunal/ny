//go:build !windows

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

// Windows dışında yalnızca geliştirme/test için konsol modu.
func main() {
	dir := flag.String("data", defaultDataDir(), "veri klasörü")
	server := flag.String("server", "", "sunucu adresi")
	key := flag.String("key", "", "kayıt anahtarı")
	flag.Parse()
	os.MkdirAll(*dir, 0o700)
	cfg := Config{Server: *server, Key: *key}
	if b, err := os.ReadFile(filepath.Join(*dir, "agent.json")); err == nil {
		jsonUnmarshal(b, &cfg)
	}
	if cfg.Server == "" || cfg.Key == "" {
		fmt.Println("kullanım: agent -server http://sunucu:8088 -key ANAHTAR [-data klasör]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	NewAgent(*dir, cfg).Run(ctx)
}
