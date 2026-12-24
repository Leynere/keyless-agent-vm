//go:build !windows

package manifest

import (
	"errors"
	"os"
	"syscall"
)

// lock takes the lock of a file. The system gives it back if the command dies.
func lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // its name is checked
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file number is small
		return nil, errors.Join(err, f.Close())
	}
	return func() { _ = f.Close() }, nil
}

func syncFolder(path string) error {
	d, err := os.Open(path) //nolint:gosec // the manifests' own folder
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
