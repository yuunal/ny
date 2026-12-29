//go:build !windows

package main

import (
	"context"

	"agenv/internal/proto"
)

func collectWifi(ctx context.Context) *proto.WifiInfo { return nil }
