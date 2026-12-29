//go:build !windows

package main

import (
	"context"
	"errors"
	"time"

	"agenv/internal/proto"
)

func scanPatches(ctx context.Context) *proto.PatchInfo {
	return &proto.PatchInfo{At: time.Now().UTC().Format(time.RFC3339), Err: "bu platformda desteklenmiyor"}
}

func installPatches(ctx context.Context, ids string) (string, error) {
	return "", errors.New("bu platformda desteklenmiyor")
}
