package sbx

import (
	"fmt"
	"syscall"
)

// memory is that of my machine, in bytes.
func memory() (uint64, error) {
	var s syscall.Sysinfo_t
	if err := syscall.Sysinfo(&s); err != nil {
		return 0, fmt.Errorf("the memory of this machine cannot be read: %w", err)
	}
	return uint64(s.Totalram) * uint64(s.Unit), nil //nolint:unconvert // Totalram has 32 bits on some processors
}
