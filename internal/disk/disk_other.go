//go:build !windows

package disk

import (
	"errors"
	"os"
	"path/filepath"
)

func busy(error) bool { return false }

// SyncAbove writes to the disk the names that the folder of path holds.
func SyncAbove(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// RealDrive has nothing to refuse: only Windows has drive letters.
func RealDrive(string) error { return nil }
