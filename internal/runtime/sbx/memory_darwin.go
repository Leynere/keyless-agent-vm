package sbx

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// memory is that of my machine, in bytes.
func memory() (uint64, error) {
	s, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return 0, fmt.Errorf("the memory of this machine cannot be read: %w", err)
	}
	var b [8]byte // syscall takes the number for a text, and cuts its last byte when it is zero
	copy(b[:], s)
	return binary.LittleEndian.Uint64(b[:]), nil
}
