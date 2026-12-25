// Package disk holds what differs between systems when a file must not be lost.
package disk

import (
	"os"
	"time"
)

// Retry tries again for a while what fails because another program has the file open. Windows then refuses to replace or
// delete it, and an antivirus or another command only holds it for an instant.
func Retry(do func() error) error {
	err := do()
	for wait := time.Millisecond; busy(err) && wait < time.Second; wait *= 2 {
		time.Sleep(wait)
		err = do()
	}
	return err
}

// Replace renames a file over another, and returns once it is on the disk.
func Replace(from, to string) error {
	if err := Retry(func() error { return os.Rename(from, to) }); err != nil {
		return err
	}
	return SyncAbove(to)
}
