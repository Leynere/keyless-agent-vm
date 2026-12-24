package values

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
)

// decompress reads a body as its Content-Encoding header says, several encodings included, up to a limit: a few bytes can
// grow to fill the memory. What it could read comes with the error.
func decompress(encoding string, body []byte, limit int64) ([]byte, error) {
	names := strings.Split(encoding, ",")
	for i := len(names) - 1; i >= 0; i-- { // the last one named was applied last
		var r io.Reader
		packed := bytes.NewReader(body)
		var err error
		switch strings.ToLower(strings.TrimSpace(names[i])) {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(packed)
		case "deflate":
			r, err = zlib.NewReader(packed)
		default:
			return body, &Unreadable{"its Content-Encoding is not one of gzip, deflate and identity"}
		}
		if err != nil {
			return body, &Unreadable{"it is not compressed as it says"}
		}
		plain, err := io.ReadAll(io.LimitReader(r, limit+1))
		switch {
		case err != nil:
			return plain, &Unreadable{"it is not compressed as it says"}
		case int64(len(plain)) > limit:
			return plain, &Unreadable{"it is too large once decompressed"}
		case packed.Len() > 0: // zlib stops at the end of its stream, and says nothing of what follows
			return plain, &Unreadable{"it holds more than what is compressed"}
		}
		body = plain
	}
	return body, nil
}
