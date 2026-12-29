//go:build !windows

package main

import (
	"context"
	"errors"

	"agenv/internal/proto"
)

func collectSvc(ctx context.Context) []proto.Svc      { return nil }
func collectHard(ctx context.Context) *proto.HardInfo { return nil }
func controlSvc(ctx context.Context, name, act string) (string, error) {
	return "", errors.New("bu platformda hizmet yönetimi desteklenmiyor")
}
