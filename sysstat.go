package main

import (
	"sync"
	"time"
)

type SysStat struct {
	CPU       float64 `json:"cpu"` // yüzde
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	DiskFree  uint64  `json:"disk_free"`
	DiskTotal uint64  `json:"disk_total"`
}

var (
	cpuMu             sync.Mutex
	cpuIdle, cpuTotal uint64
	cpuAt             time.Time
	cpuLast           float64
)

func sysStat(dir string) SysStat {
	cpuMu.Lock()
	defer cpuMu.Unlock()
	idle, total, mu, mt, df, dt := readSys(dir)
	if cpuAt.IsZero() {
		time.Sleep(300 * time.Millisecond)
		i2, t2, _, _, _, _ := readSys(dir)
		cpuIdle, cpuTotal, cpuAt = idle, total, time.Now()
		idle, total = i2, t2
	}
	if total > cpuTotal && time.Since(cpuAt) > time.Second {
		cpuLast = 100 * (1 - float64(idle-cpuIdle)/float64(total-cpuTotal))
		cpuIdle, cpuTotal, cpuAt = idle, total, time.Now()
	} else if total > cpuTotal && cpuLast == 0 {
		cpuLast = 100 * (1 - float64(idle-cpuIdle)/float64(total-cpuTotal))
	}
	if cpuLast < 0 {
		cpuLast = 0
	}
	return SysStat{cpuLast, mu, mt, df, dt}
}
