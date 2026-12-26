package sbx

import (
	"fmt"
	"syscall"
	"unsafe"
)

var globalMemoryStatusEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

// memory is that of my machine, in bytes.
func memory() (uint64, error) {
	var s struct { // MEMORYSTATUSEX
		length, load uint32
		total        uint64
		_            [6]uint64
	}
	s.length = uint32(unsafe.Sizeof(s))
	if ok, _, err := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&s))); ok == 0 { //nolint:gosec // the only way to pass it
		return 0, fmt.Errorf("the memory of this machine cannot be read: %w", err)
	}
	return s.total, nil
}
