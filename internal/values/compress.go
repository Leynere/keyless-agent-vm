package values

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
)

// decompress reads a body as its Content-Encoding header says, several encodings included, up to a limit: a few bytes can
// grow to fill the memory. What it could read comes with the error.
func decompress(encoding string, body []byte, limit int64) ([]byte, error) {
	names := strings.Split(encoding, ",")
	for i := len(names) - 1; i >= 0; i-- { // the last one named was applied last
		packed, headers := bytes.NewReader(body), 0
		var r io.Reader
		var err error
		switch strings.ToLower(strings.TrimSpace(names[i])) {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			r, err = newParts(packed, &headers)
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
		case packed.Len() > 0, headers > maxHeaders: // zlib stops at the end of its stream, and says nothing of what follows
			return plain, &Unreadable{"it holds more than what is compressed, or too many parts"}
		}
		body = plain
	}
	return body, nil
}

const maxHeaders = 1 << 10 // bytes of a gzip body's headers that are not in what it decompresses to: a file's name, at most

// parts reads a gzip body, which can be several ones in a row, and counts what a sender can write in their headers.
type parts struct {
	*gzip.Reader
	from    *bytes.Reader
	headers *int
}

func newParts(from *bytes.Reader, headers *int) (*parts, error) {
	r, err := gzip.NewReader(from)
	if err != nil {
		return nil, err
	}
	p := &parts{r, from, headers}
	p.count()
	return p, nil
}

func (p *parts) count() {
	p.Multistream(false)
	*p.headers += 6 + len(p.Extra) + len(p.Name) + len(p.Comment) // 6: its date and system
}

func (p *parts) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	if err := p.Reset(p.from); err != nil { // io.EOF after the last one
		return n, err
	}
	p.count()
	return n, nil
}
