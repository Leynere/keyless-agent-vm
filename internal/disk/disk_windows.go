package disk

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const sharingViolation syscall.Errno = 32

func busy(err error) bool {
	return errors.Is(err, sharingViolation) || errors.Is(err, syscall.ERROR_ACCESS_DENIED)
}

// SyncAbove does nothing: Windows has no such call, and NTFS writes its renames in its journal.
func SyncAbove(string) error { return nil }

var queryDosDevice = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryDosDeviceW")

// RealDrive refuses a drive letter that stands for a folder, as subst makes them: C: for example.
func RealDrive(volume string) error {
	name, err := syscall.UTF16PtrFromString(volume)
	if err != nil {
		return err
	}
	target := make([]uint16, 1024)
	n, _, err := queryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&target[0])), uintptr(len(target))) //nolint:gosec // the only way to pass them
	if n == 0 {
		return fmt.Errorf("the drive %s cannot be looked at: %w", volume, err)
	}
	if strings.HasPrefix(syscall.UTF16ToString(target), `\??\`) {
		return fmt.Errorf("the drive %s stands for a folder: write the real path", volume)
	}
	return nil
}
