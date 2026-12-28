//go:build !windows && !linux

package main

func readSys(dir string) (idle, total uint64, memUsed, memTotal, diskFree, diskTotal uint64) { return }
