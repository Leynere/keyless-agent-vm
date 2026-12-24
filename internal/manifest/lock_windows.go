package manifest

import "syscall"

// lock opens a file that nobody else can open meanwhile. Windows closes it by itself if the command dies.
func lock(path string) (func(), error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = syscall.CloseHandle(h) }, nil
}

// syncFolder does nothing: Windows has no such call, and NTFS writes its renames in its journal.
func syncFolder(string) error { return nil }
