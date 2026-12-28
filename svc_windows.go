//go:build windows

package main

import (
	"context"
	"log"
	"os"
	"os/signal"

	"golang.org/x/sys/windows/svc"
)

type winSvc struct {
	dir, listen string
	demo        bool
}

func (w *winSvc) Execute(args []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, w.dir, w.listen, w.demo) }()
	st <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				log.Println("HATA:", err)
				return false, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}

func runAsService(dir, listen string, demo bool) bool {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false
	}
	setupLog(dir)
	log.SetFlags(log.LstdFlags)
	if err := svc.Run("NetworkYonetimi", &winSvc{dir, listen, demo}); err != nil {
		log.Println("servis hatası:", err)
	}
	return true
}

func notifyContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}
