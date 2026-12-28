//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readSys(dir string) (idle, total uint64, memUsed, memTotal, diskFree, diskTotal uint64) {
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		if l := strings.SplitN(string(b), "\n", 2)[0]; strings.HasPrefix(l, "cpu ") {
			for i, f := range strings.Fields(l)[1:] {
				n, _ := strconv.ParseUint(f, 10, 64)
				total += n
				if i == 3 || i == 4 {
					idle += n
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var avail uint64
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			n, _ := strconv.ParseUint(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				memTotal = n * 1024
			case "MemAvailable:":
				avail = n * 1024
			}
		}
		memUsed = memTotal - avail
	}
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) == nil {
		diskFree, diskTotal = st.Bavail*uint64(st.Bsize), st.Blocks*uint64(st.Bsize)
	}
	return
}
