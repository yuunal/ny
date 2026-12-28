//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	k32          = windows.NewLazySystemDLL("kernel32.dll")
	pMemStatus   = k32.NewProc("GlobalMemoryStatusEx")
	pSystemTimes = k32.NewProc("GetSystemTimes")
)

type memStatusEx struct {
	Length, MemoryLoad                                                          uint32
	TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirt uint64
	AvailExtendedVirtual                                                        uint64
}

func ft(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func readSys(dir string) (idle, total uint64, memUsed, memTotal, diskFree, diskTotal uint64) {
	var m memStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := pMemStatus.Call(uintptr(unsafe.Pointer(&m))); r != 0 {
		memTotal, memUsed = m.TotalPhys, m.TotalPhys-m.AvailPhys
	}
	var i, k, u windows.Filetime
	if r, _, _ := pSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u))); r != 0 {
		idle, total = ft(i), ft(k)+ft(u) // kernel süresi boşta süresini de içerir
	}
	if p, err := windows.UTF16PtrFromString(dir); err == nil {
		var free, tot, tf uint64
		if windows.GetDiskFreeSpaceEx(p, &free, &tot, &tf) == nil {
			diskFree, diskTotal = free, tot
		}
	}
	return
}
