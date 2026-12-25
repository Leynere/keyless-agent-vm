//go:build !windows

package transfer

// markDownloaded does nothing: only Windows has the Mark of the Web.
func markDownloaded(string) error { return nil }
