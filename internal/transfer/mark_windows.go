package transfer

import "os"

// markDownloaded writes the Mark of the Web, so that Windows warns before it opens or runs the file.
func markDownloaded(path string) error {
	return os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600)
}
